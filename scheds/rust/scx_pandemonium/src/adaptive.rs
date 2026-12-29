// PANDEMONIUM ADAPTIVE CONTROL LOOP
// SINGLE-THREAD CLOSED-LOOP TUNING SYSTEM
//
// ONE THREAD: MONITOR LOOP (1-SECOND CONTROL LOOP)
//   READS THE PER-CPU QUEUE RINGS AND BUILDS THE LIVE LOAD
//   GRAPH: EACH DOMAIN'S LANE DEPTH, QUEUE CLOCK AND ARRIVALS. EVERY MEASURE
//   IS RECOMPUTED FROM THE RAW WINDOW EACH TICK.
//
//   EVERY KNOB IS DERIVED, NONE ARE LEARNED. Idle share, HVG lambda and Bandt-Pompe
//   H -> the regime's base slice. Per domain: Depth -> slice, burstiness -> batch
//   ceiling, Hurst, tail and lag-1 -> rescue threshold, queued wait -> hold.
//   There is no expert set, no loss pathway and no convergence
//   window: a derived knob is correct this tick, where a learned one was
//   correct several convergence windows later if the regime held still.
//
// BPF FILLS THE RINGS, RUST READS AND REACTS. RUST WRITES KNOBS,
// BPF READS THEM ON THE VERY NEXT SCHEDULING DECISION.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;

use crate::bpf_intf::{PHI_BASE_MAX_NS, PHI_BASE_MIN_NS};
use crate::chaos::{self, Priced, RawWindow};
use crate::scheduler::{DEPTH_RING_SLOTS, REFILL_RING_SLOTS, RefillRing, Scheduler};
use crate::topology::CpuTopology;
use crate::tuning::{self, Regime, detect_regime, scaled_regime_knobs};

// THE REGIME WINDOWS READ THE RING, ONE MACHINE-WIDE SAMPLE PER BUCKET: THE
// IDLE-HIT SHARE OF THE BUCKET'S RUNS (PERCENT) AND ITS WAKES, OVER THE SAME
// WINDOW_SPAN_S AS EVERY GRAPH SERIES, 64-256 SAMPLES. THE REGIME'S MEMORY IS
// 1.6S INSTEAD OF 16 ONE-SECOND SAMPLES, AND HVG AND BANDT-POMPE READ A SERIES
// LONG ENOUGH TO TELL ORDER FROM NOISE (t07). HVG IS O(N^2), 65,536
// COMPARISONS AT 256; BP D=3 GETS 254 LENGTH-3 PATTERNS OVER 6 BUCKETS.

// RQA WINDOW. rqa_det REPORTS FROM RQA_MIN_SAMPLES, SO RQA-DET READS THE NEWEST
// RQA_MIN_SAMPLES BUCKETS OF THE SAME IDLE-HIT SHARE ON A WINDOW OF ITS OWN.
const RQA_WIN: usize = chaos::RQA_MIN_SAMPLES;

// DEPTH WINDOW SIZE. The depth series are fed from the BPF depth ring, one
// sample per bucket (a quarter of the oscillator's damped period, 6.28ms at the
// 12C reference), not one per second. 256 is where every lens in sublimation's
// battery reports, and it fills in 1.6s at the 12C reference. It is the most a
// window holds; the windows span time (WINDOW_SPAN_S).
const DEPTH_WIN: usize = 256;

// THE DEPTH WINDOWS SPAN TIME, NOT BUCKETS: 256 buckets of the 12C reference's
// 6.28ms, 1.608s, at every width, never under WINDOW_MIN samples. 256 buckets
// of 2C's 100.5ms spanned 25.7s and held a storm's reading long after it ended
// (research t22).
const WINDOW_SPAN_S: f64 = 1.608;
const WINDOW_MIN: usize = 64;

// THE EVIDENCE BAND. A derived field writes only when it moved from the value
// last written by more than EVIDENCE_K times its own spread over its last
// EVIDENCE_TICKS derivations. The derivation's sensors move every tick with
// their own sampling noise, and exact-equality writes wrote on 127-129 of 129
// ticks (research t22).
pub const EVIDENCE_TICKS: usize = 16;
const EVIDENCE_K: f64 = 2.0;

// THE REFILL READING (research t14). stopping() APPENDS EVERY RUN THAT ENDED A
// CLASSED WAKE TO THAT CPU's RING: THE TASK, WHETHER THE WAKER RAN ACROSS THE
// L3, AND THE SERVICE IT RENDERED. A TASK POOLS ITS STINTS PER CLASS, AT MOST
// REFILL_TICK_STINTS OF A TICK's EVENLY THINNED, SO A POOL SPANS THE LAST
// REFILL_SPAN_TICKS OF A BUSY TASK AND ALL OF A QUIET ONE. A TASK WITH
// REFILL_MIN_STINTS IN BOTH IS ITS OWN CONTROL: ITS MEDIAN STINT AFTER A
// CROSS-L3 WAKE LESS ITS MEDIAN AFTER A SAME-L3 ONE. THE READING IS THE MEDIAN
// OF THOSE OVER THE PAIRED TASKS, SO A LONG-STINT TASK COUNTS ONCE, NOT ONCE PER
// STOP, AND NO TAIL SETS THE LEVEL; UNDER REFILL_MIN_TASKS NOTHING IS READ. A
// DRAIN TAKES EACH RING's NEWEST SLOTS LESS REFILL_RING_MARGIN, SO A CPU THAT
// LOGS MORE THAN THAT A SECOND IS SAMPLED, NOT READ WHOLE. A TASK QUIET FOR A
// SPAN LEAVES THE TABLE.
const REFILL_TASKS: usize = 1024;
const REFILL_PROBE: usize = 16;
pub const REFILL_SPAN_TICKS: u64 = EVIDENCE_TICKS as u64;
pub const REFILL_TICK_STINTS: usize = 16;
const REFILL_TASK_SLOTS: usize = EVIDENCE_TICKS * REFILL_TICK_STINTS;
pub const REFILL_MIN_STINTS: usize = 20;
const REFILL_MIN_TASKS: usize = 3;
pub const REFILL_MIN_TICKS: usize = 4;
// AN APPEND RACING THE COPY OVERWRITES A RING's OLDEST SLOTS; A DRAIN STOPS THIS
// SHORT OF THEM.
pub const REFILL_RING_MARGIN: usize = 64;
// A TASK's PROBE RUN STARTS AT THE TOP 10 BITS OF ITS PID's FIBONACCI HASH.
const _: () = assert!(REFILL_TASKS == 1 << 10);

// THE CROSSING TO WRITE: THE WINDOW's MEAN PAIRED REFILL ON BPF's RAIL, SO WHAT
// IS WRITTEN IS WHAT BPF CHARGES A MOVE ACROSS AN L3, ONCE IT LEAVES THE BAND
// AROUND WHAT IS WRITTEN; ELSE THE WRITTEN VALUE. THE BAND IS THE READINGS' OWN
// SPREAD, UNCLAMPED, SO A WORKLOAD UNDER THE FLOOR HOLDS THE FLOOR.
pub fn phi_base_candidate(win: &RawWindow<EVIDENCE_TICKS>, written: u64) -> u64 {
    if win.iter().count() < REFILL_MIN_TICKS {
        return written;
    }
    let v = (chaos::mean(win).round().max(0.0) as u64).clamp(PHI_BASE_MIN_NS, PHI_BASE_MAX_NS);
    let band = chaos::stdev(win).map_or(0.0, |s| EVIDENCE_K * s);
    if written == 0 || (v as f64 - written as f64).abs() > band {
        v
    } else {
        written
    }
}

#[derive(Clone, Copy)]
pub struct RefillTask {
    pub pid: u32,     // 0 = FREE
    seen: u64,        // TICK OF ITS NEWEST RECORD
    tick_n: [u32; 2], // THIS TICK's RECORDS PER CLASS
    tick_k: [u32; 2], // OF THOSE, HOW MANY THE POOLING PASS WALKED
    pub n: [u32; 2],  // STINTS POOLED, SAME-L3 [0], CROSS-L3 [1]
    stint: [[u32; REFILL_TASK_SLOTS]; 2],
}

impl RefillTask {
    const FREE: Self = Self {
        pid: 0,
        seen: 0,
        tick_n: [0; 2],
        tick_k: [0; 2],
        n: [0; 2],
        stint: [[0; REFILL_TASK_SLOTS]; 2],
    };

    fn lapsed(&self, tick: u64) -> bool {
        self.seen + REFILL_SPAN_TICKS < tick
    }
}

pub struct RefillReading {
    pub paired_ns: f64,
}

// THE TASK TABLE, ALLOCATED ONCE (~2.1MB); THE SCRATCH VECTORS KEEP THEIR
// CAPACITY.
pub struct RefillPairs {
    pub task: Vec<RefillTask>,
    head: Vec<u32>,
    take: Vec<usize>,
    slot: Vec<u32>,
    diff: Vec<f64>,
}

// THE TASK's SLOT: ITS OWN, ELSE THE FIRST FREE OR LAPSED ONE IN ITS PROBE RUN,
// CLEARED. None WHEN THE RUN HOLDS ONLY LIVE TASKS.
fn refill_seat(task: &mut [RefillTask], pid: u32, tick: u64) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    let base = (pid.wrapping_mul(0x9E37_79B1) >> 22) as usize;
    let mut open = None;
    for j in 0..REFILL_PROBE {
        let i = (base + j) & (REFILL_TASKS - 1);
        if task[i].pid == pid {
            open = Some(i);
            break;
        }
        if open.is_none() && (task[i].pid == 0 || task[i].lapsed(tick)) {
            open = Some(i);
        }
    }
    let t = &mut task[open?];
    if t.pid != pid || t.lapsed(tick) {
        *t = RefillTask {
            pid,
            seen: tick,
            ..RefillTask::FREE
        };
    } else if t.seen != tick {
        t.seen = tick;
        t.tick_n = [0; 2];
        t.tick_k = [0; 2];
    }
    open
}

fn refill_rec(r: &RefillRing, age: usize) -> u64 {
    r.rec[r.head.wrapping_sub(1 + age as u32) as usize % REFILL_RING_SLOTS]
}

// t14's MEDIAN (sim::stats::quantile AT 0.5): THE MIDDLE RANK, OR THE MEAN OF THE
// TWO MIDDLE RANKS. CALLERS PASS AT LEAST ONE VALUE.
fn median_u32(xs: &[u32]) -> f64 {
    let mut buf = [0u32; REFILL_TASK_SLOTS];
    let v = &mut buf[..xs.len()];
    v.copy_from_slice(xs);
    let n = v.len();
    let (_, mid, above) = v.select_nth_unstable((n - 1) / 2);
    let lo = *mid as f64;
    if n % 2 == 1 {
        lo
    } else {
        (lo + above.iter().copied().min().unwrap_or(*mid) as f64) / 2.0
    }
}

fn median_f64(v: &mut [f64]) -> f64 {
    let n = v.len();
    let (_, mid, above) = v.select_nth_unstable_by((n - 1) / 2, f64::total_cmp);
    let lo = *mid;
    if n % 2 == 1 {
        lo
    } else {
        (lo + above.iter().copied().fold(f64::INFINITY, f64::min)) / 2.0
    }
}

impl RefillPairs {
    pub fn new() -> Self {
        Self {
            task: vec![RefillTask::FREE; REFILL_TASKS],
            head: Vec::new(),
            take: Vec::new(),
            slot: Vec::new(),
            diff: Vec::with_capacity(REFILL_TASKS),
        }
    }

    // EACH CPU's RECORDS SINCE THE LAST DRAIN, AT MOST ITS RING LESS THE MARGIN,
    // NEWEST KEPT, WALKED OLDEST FIRST BY AGE ACROSS THE CPUs SO NO CPU's RECORDS
    // CROWD ANOTHER's OUT OF A TASK's THINNING. PASS ONE SEATS THE TASKS AND
    // COUNTS EACH CLASS THIS TICK; PASS TWO POOLS EVERY stride-TH. THE FIRST
    // DRAIN SEEDS THE HEADS.
    pub fn ingest(&mut self, rings: &[RefillRing], tick: u64) {
        if self.head.len() != rings.len() {
            self.head = rings.iter().map(|r| r.head).collect();
            return;
        }
        let cap = REFILL_RING_SLOTS - REFILL_RING_MARGIN;
        self.take.clear();
        for (h, r) in self.head.iter_mut().zip(rings) {
            let d = r.head.wrapping_sub(*h) as usize;
            self.take.push(d.min(cap));
            *h = r.head;
        }
        let deepest = self.take.iter().copied().max().unwrap_or(0);
        self.slot.clear();
        for age in (0..deepest).rev() {
            for (r, &k) in rings.iter().zip(&self.take) {
                if age < k {
                    let rec = refill_rec(r, age);
                    let s = refill_seat(&mut self.task, (rec >> 33) as u32, tick);
                    if let Some(i) = s {
                        self.task[i].tick_n[(rec >> 32) as usize & 1] += 1;
                    }
                    self.slot.push(s.map_or(u32::MAX, |i| i as u32));
                }
            }
        }
        let mut j = 0;
        for age in (0..deepest).rev() {
            for (r, &k) in rings.iter().zip(&self.take) {
                if age < k {
                    let s = self.slot[j];
                    j += 1;
                    if s == u32::MAX {
                        continue;
                    }
                    let rec = refill_rec(r, age);
                    let c = (rec >> 32) as usize & 1;
                    let t = &mut self.task[s as usize];
                    if t.tick_k[c] % t.tick_n[c].div_ceil(REFILL_TICK_STINTS as u32) == 0 {
                        t.stint[c][t.n[c] as usize % REFILL_TASK_SLOTS] = rec as u32;
                        t.n[c] = t.n[c].wrapping_add(1);
                    }
                    t.tick_k[c] += 1;
                }
            }
        }
    }

    // THE PAIRED MEDIAN OVER THE TASKS SEEN WITHIN A SPAN. None UNDER
    // REFILL_MIN_TASKS.
    pub fn reading(&mut self, tick: u64) -> Option<RefillReading> {
        self.diff.clear();
        for t in &self.task {
            if t.pid == 0 || t.lapsed(tick) {
                continue;
            }
            let held = t.n.map(|n| (n as usize).min(REFILL_TASK_SLOTS));
            if held.iter().any(|&h| h < REFILL_MIN_STINTS) {
                continue;
            }
            let same = median_u32(&t.stint[0][..held[0]]);
            let cross = median_u32(&t.stint[1][..held[1]]);
            if same > 0.0 {
                self.diff.push(cross - same);
            }
        }
        if self.diff.len() < REFILL_MIN_TASKS {
            return None;
        }
        Some(RefillReading {
            paired_ns: median_f64(&mut self.diff),
        })
    }
}

// REGIME THRESHOLDS, PROFILES, AND KNOB COMPUTATION LIVE IN tuning.rs
// (ZERO BPF DEPENDENCIES, TESTABLE OFFLINE)

// THE LIVE LOAD GRAPH
//
// Each domain's series over the last window: its lane depth, its queue clock,
// the wait of the tasks its CPUs ran, and its arrivals. The chip's electrical
// graph is a constant and R_eff already prices against it; this is the graph
// the WORKLOAD forms, which moves every second and which nothing measured.
//
// THE KNOBS READ THE DOMAIN'S LANE DEPTH; THE QUEUE CLOCK RIDES BESIDE IT.
// Per-CPU seat depth reads empty under load (the hand-off seats tasks on local
// DSQs the depth sample never saw). The domain derivation reads the domain's
// requeues waiting on its CPUs' lanes, the population the domain overflow held
// before it; fed the arrivals' Fano lenses instead it lowered the rescue
// threshold everywhere and lost the 8C deadline win the depth lenses hold. The
// domain queue clock is carried for the levers that read a wait.
//
// BPF cannot build this. It reads a peer's queue clock where it places and
// steals, but each lens here needs a series' whole window, f64 and loops the
// verifier has no bound for. This is the half of the boundary that justifies a
// userspace loop existing at all.
pub struct LoadGraph {
    // THE CPUs, EACH DERIVED A KNOB SET.
    pub n: usize,
    // THE DOMAIN SERIES, WHERE THE LOAD IS. The hand-off seats wakes on local
    // DSQs, so the seats read near-empty under load while the lanes hold the
    // waiting requeues, summed over the domain's CPUs. The knob derivations
    // read these, each CPU its own domain's, indexed by the domain id its ring
    // reports. NaN / None where a domain has no series yet.
    pub dom_depth: Vec<f64>,
    // ITS TAIL: the longest wait a run of its CPUs ended over the last second, in
    // us. Set by the loop, which knows how many buckets a second holds.
    pub dom_tail: Vec<f64>,
    // ITS QUEUED WAIT: the mean wait of the runs that queued, idle-seated wakes
    // left out, in us. Set by the loop. The standing hold reads it.
    pub dom_qwait: Vec<f64>,
    // THE CoDel EQUILIBRIUM BPF APPLIES, IN us, THAT THE QUEUED WAIT IS JUDGED
    // AGAINST. Set by the loop; NaN until it is.
    pub eq_us: f64,
    pub dom_burst: Vec<Option<chaos::Priced>>,
    // CRITICAL SLOWING per domain: lag-1 of the queue clock on ranks, the
    // samples it read, and its rise since the previous built tick (set by the
    // loop).
    pub dom_lag1: Vec<f64>,
    pub dom_lag1_n: Vec<usize>,
    pub dom_rise: Vec<f64>,
    pub dom_persist: Vec<Option<chaos::Priced>>,
    pub cpu_dom: Vec<Option<usize>>,
}

// CRITICAL SLOWING ON RANKS. The lag-1 autocorrelation of a window's ranks,
// ties broken by a fixed hash of position: A tie carries no order, and on ranks
// the IID null is N(-1/W, 1/W) whatever the series' marginal (research t32).
// NaN under 64 samples.
pub fn ranked_lag1<const N: usize>(w: &RawWindow<N>) -> f64 {
    let xs: Vec<f64> = w.iter().collect();
    if xs.len() < 64 {
        return f64::NAN;
    }
    let key = |i: usize| {
        let mut z = (i as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut idx: Vec<usize> = (0..xs.len()).collect();
    idx.sort_by(|&a, &b| {
        xs[a]
            .partial_cmp(&xs[b])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(key(a).cmp(&key(b)))
    });
    let mut ranks = vec![0.0; xs.len()];
    for (k, &i) in idx.iter().enumerate() {
        ranks[i] = k as f64;
    }
    let mut r = RawWindow::<N>::new();
    for x in ranks {
        r.push(x);
    }
    chaos::lag1_autocorr_priced(&r)
        .map(|p| p.value)
        .unwrap_or(f64::NAN)
}

impl LoadGraph {
    // dom_win: the domain's lane depth per bucket; dom_wait_win: its queue
    // clock; dom_cnt_win: its CPUs' arrivals pooled; cpu_dom: each CPU's domain.
    pub fn build<const N: usize>(
        dom_win: &[RawWindow<N>],
        dom_wait_win: &[RawWindow<N>],
        dom_cnt_win: &[RawWindow<N>],
        cpu_dom: &[Option<usize>],
    ) -> LoadGraph {
        let mean_or_nan = |w: &RawWindow<N>| {
            if w.is_empty() {
                f64::NAN
            } else {
                chaos::mean(w)
            }
        };
        let dom_depth = dom_win.iter().map(mean_or_nan).collect();
        // Burstiness is a statistic of an arrival process, so it reads the
        // domain's pooled arrivals. Persistence reads the lane depth, as the
        // slice does: Whether a deep queue stays deep is the rescue's question,
        // and the arrivals' Hurst holds 0.49-0.52 at every width, which leaves
        // the threshold at its base.
        // PRICED, NOT GATED. Each answers wherever its arithmetic is defined and
        // carries how much the window is worth; the derivations below scale their
        // effect by that confidence. A knob moves a little on thin evidence and
        // fully on a complete window, instead of not at all and then all at once.
        let dom_burst = dom_cnt_win
            .iter()
            .map(chaos::kim_jo_counts_priced)
            .collect();
        let dom_persist = dom_win
            .iter()
            .map(chaos::veitch_abry_hurst_priced)
            .collect();
        let dom_lag1 = dom_wait_win.iter().map(ranked_lag1).collect();
        let dom_lag1_n = dom_wait_win.iter().map(|w| w.iter().count()).collect();
        LoadGraph {
            n: cpu_dom.len(),
            dom_lag1,
            dom_lag1_n,
            dom_rise: Vec::new(),
            dom_depth,
            dom_tail: Vec::new(),
            dom_qwait: Vec::new(),
            eq_us: f64::NAN,
            dom_burst,
            dom_persist,
            cpu_dom: cpu_dom.to_vec(),
        }
    }

    // DERIVE PER-CPU SLICE PRESSURE FROM THE GRAPH.
    //
    // This is what the graph is FOR. A CPU carrying a deep queue needs a
    // shorter slice so the queue drains. A CPU near-empty keeps the base: its
    // running task is not contending, and dispatch's keep-prev already lets it
    // run on without a context switch, so a longer slice there only lengthens
    // the hold a wakee meets when one does arrive. One slice for the whole
    // machine would solve the average of a distribution it cannot see -- the
    // average being wrong for every CPU that is not at the mean.
    //
    // DERIVED, NOT LEARNED. There is no loss signal, no convergence window and
    // no weight vector: depth is measured and the slice follows from it this
    // tick, the way codel_eq_ns is computed from R_eff.
    //
    // EACH CPU READS ITS DOMAIN. The readings are pooled over an L3's CPUs, so
    // the CPUs of one domain derive the same knobs: the derivation is
    // per-domain, written per CPU. A CPU whose domain is not yet known, or whose
    // domain has no series, keeps the base.
    //
    // Returns one knob set per CPU, seeded from `base` so every field the graph
    // does not own is carried through untouched.
    pub fn derive_percpu_knobs(
        &self,
        base: &crate::tuning::TuningKnobs,
    ) -> Vec<crate::tuning::TuningKnobs> {
        // Reference depth: the mean over domains that actually reported. A
        // domain at the reference keeps the base slice exactly, so a uniformly
        // loaded machine, and any machine with a single domain, keeps the base
        // slice and moves on shape and persistence alone.
        let present: Vec<f64> = self
            .dom_depth
            .iter()
            .copied()
            .filter(|d| d.is_finite())
            .collect();
        let refd = if present.is_empty() {
            0.0
        } else {
            present.iter().sum::<f64>() / present.len() as f64
        };
        (0..self.n)
            .map(|i| {
                let mut k = *base;
                // THE WAKER'S SEAT. The layer turns on the BPF's leaving-waker
                // partner seat at the measured departure bound, on every CPU and
                // before any series gates the rest; the BPF arm leaves it off.
                k.waker_leave_ns = tuning::WAKER_LEAVE_NS;
                let Some(dom) = self.cpu_dom.get(i).copied().flatten() else {
                    return k;
                };
                let d = self.dom_depth.get(dom).copied().unwrap_or(f64::NAN);
                // Absent series or a flat machine: the slice carries the base.
                // Every reading below prices itself, so only the slice is gated;
                // a domain with no lane depth still prices its batch and rescue.
                if d.is_finite() && refd > f64::EPSILON {
                    // Deeper than reference -> shorter slice, down to 1/2. A
                    // CPU at or under the reference keeps the base slice, never
                    // more: Shorten-only is the form proven on frame contended
                    // at N = 5 (v5.24.0, 1% lows +7.5 over the BPF arm), and the
                    // 2x a shallow domain once took gave frame contended's
                    // hogs the longer hold (1% lows avg 224 against 264).
                    let ratio = (refd / (d + refd).max(f64::EPSILON) * 2.0).clamp(0.5, 1.0);
                    k.slice_ns = ((base.slice_ns as f64) * ratio) as u64;
                }

                // BURSTINESS -> BATCH CEILING.
                // Paced traffic (B < 0) means steady arrivals, so a long
                // ceiling holds the CPU against work that is genuinely queued:
                // shortened by up to 50% across [-1, 0]. Bursty traffic
                // (B > 0) arrives in clumps, so a longer ceiling lets a clump
                // drain in fewer cuts: lengthened by up to 50% across [0, 1].
                if let Some(b) = self.dom_burst.get(dom).and_then(|v| *v) {
                    // weighted() collapses toward the neutral factor 1.0 as
                    // confidence falls, so a thin window nudges rather than swings.
                    let f = Priced {
                        value: 1.0 + 0.5 * b.value.clamp(-1.0, 1.0),
                        confidence: b.confidence,
                    }
                    .weighted(1.0);
                    k.batch_slice_ns = ((base.batch_slice_ns as f64) * f) as u64;
                }

                // PERSISTENCE -> CoDel RESCUE THRESHOLD.
                // H > 0.5 says this domain's load pattern tends to continue, so a
                // queue that is deep now will likely still be deep: Rescue
                // sooner. H < 0.5 is mean-reverting and asks for a later rescue,
                // which the tail step below takes back wherever it has a reading.
                // Centered on H = 0.5 so an uncorrelated domain keeps the base
                // exactly.
                if let Some(h) = self.dom_persist.get(dom).and_then(|v| *v) {
                    let f = Priced {
                        value: (1.0f64 - (h.value.clamp(0.0, 1.0) - 0.5)).clamp(0.5, 1.5),
                        confidence: h.confidence,
                    }
                    .weighted(1.0);
                    k.codel_thresh_ns = ((base.codel_thresh_ns as f64) * f) as u64;
                }

                // THE TAIL -> RESCUE SOONER. Where the domain's last-second
                // tail wait reaches past the base threshold, rescue sooner in
                // proportion, down to half at a tail of twice the base. With any
                // tail read the threshold is held to the base. Lowers, never raises.
                let tail = self.dom_tail.get(dom).copied().unwrap_or(f64::NAN);
                if tail.is_finite() && tail > 0.0 {
                    let base_us = base.codel_thresh_ns as f64 / 1000.0;
                    let f = (base_us / tail).clamp(0.5, 1.0);
                    k.codel_thresh_ns = k
                        .codel_thresh_ns
                        .min(((base.codel_thresh_ns as f64) * f) as u64);
                }

                // QUEUE CLOCK -> STANDING HOLD. A standing task may hold the
                // CPU for standing_targets CoDel targets. A domain whose queued
                // runs (idle-seated wakes left out, which wait ~0us) wait longer
                // than the equilibrium target pays for those holds: shorter,
                // down to half. A domain at or under the equilibrium keeps the
                // base, never more, as task_slice reads the knob and as the
                // slice above: A hold lengthened under a shallow queue is the
                // hold a frame thread waits out behind a hog (frame contended).
                let eq_us = self.eq_us;
                let dw = self.dom_qwait.get(dom).copied().unwrap_or(f64::NAN);
                if eq_us > 0.0 && dw.is_finite() && dw > 0.0 {
                    let f = (eq_us / dw).clamp(0.5, 1.0);
                    k.standing_targets =
                        ((base.standing_targets as f64) * f).round().max(1.0) as u64;
                }

                // CRITICAL SLOWING -> RESCUE SOONER. A domain whose queue clock
                // recovers from each perturbation more slowly than a tick ago
                // is nearing a tail. Priced by the rise's null spread at this
                // window, sqrt(2/W): Silent while the rise is noise, toward half
                // as it reaches twice the one-sided 5% point (research t34: AUC
                // 0.84-0.90 ahead of fork-thread's tail events). Lowers, never
                // raises.
                let rise = self.dom_rise.get(dom).copied().unwrap_or(f64::NAN);
                let win = self.dom_lag1_n.get(dom).copied().unwrap_or(0) as f64;
                if rise.is_finite() && win >= 64.0 {
                    let z = rise / (2.0 / win).sqrt();
                    let s = ((z - 1.645) / 1.645).clamp(0.0, 1.0);
                    if s > 0.0 {
                        let f = 1.0 - 0.5 * s;
                        k.codel_thresh_ns = k
                            .codel_thresh_ns
                            .min(((base.codel_thresh_ns as f64) * f) as u64);
                    }
                }
                k
            })
            .collect()
    }
}

// MONITOR LOOP

// 1-SECOND CONTROL LOOP. READS THE QUEUE RINGS, DETECTS WORKLOAD REGIME,
// TIGHTENS/RELAXES KNOBS.
// RUNS ON THE MAIN THREAD.
pub fn monitor_loop(
    sched: &mut Scheduler,
    shutdown: &'static AtomicBool,
    nr_cpus: u64,
) -> Result<bool> {
    // HOTPLUG POLL STATE: the CPUs online as last observed. The poll below
    // re-derives topology on change AND refreshes the Rust-local tau_ns --
    // without that refresh, a hotplug that changes tau without flipping the
    // regime leaves every knob derived off pre-hotplug tau until a regime
    // change happens to land.
    let mut last_online = CpuTopology::online_cpus();
    // nr_cpus IS HOW MANY CPUS ARE ONLINE, WHICH THE REGIME'S KNOBS SCALE BY. A
    // HOTPLUG COUNTS THEM AGAIN.
    let mut nr_cpus = nr_cpus;
    let mut regime = Regime::Mixed;

    // CHAOS RAW WINDOWS, ONE SAMPLE PER RING BUCKET. THE IDLE-HIT SHARE DRIVES
    // REGIME DETECTION; THE WAKES' BANDT-POMPE ENTROPY FEEDS IT TOO AND FLAGS
    // CHAOS CROSSINGS (BANDT-POMPE IS ORDINAL, SO ABSOLUTE RATE SCALE DOES NOT
    // MATTER -- THE PATTERN DOES).
    let mut idle_win: RawWindow<DEPTH_WIN> = RawWindow::new();
    let mut wake_win: RawWindow<DEPTH_WIN> = RawWindow::new();
    let mut rqa_win: RawWindow<RQA_WIN> = RawWindow::new();
    // DOMAIN LANE DEPTH WINDOWS, ONE PER DOMAIN, indexed by the domain id the
    // ring reports. Each sample sums the lane depth of the domain's CPUs that
    // ticked in the bucket, the requeues waiting there, where a saturated
    // population sits; a CPU's seat reads near-empty under load, where the
    // hand-off puts a wake on the local DSQ.
    let mut dom_win: Vec<RawWindow<DEPTH_WIN>> = Vec::new();
    let mut dom_acc: Vec<(f64, u32)> = Vec::new();
    // Per domain, its queue clock: its CPUs' waits in a bucket, pooled by run,
    // in us.
    let mut dom_wait_win: Vec<RawWindow<DEPTH_WIN>> = Vec::new();
    // Per domain, the longest wait a run of its CPUs ended in the bucket, us,
    // and its window: What the mean above takes a stall into.
    let mut dom_max_win: Vec<RawWindow<DEPTH_WIN>> = Vec::new();
    let mut dom_macc: Vec<f64> = Vec::new();
    // EACH DOMAIN'S LAG-1 ON RANKS AS OF THE PREVIOUS BUILT TICK, FOR ITS RISE.
    let mut prev_dom_lag1: Vec<f64> = Vec::new();
    let mut dom_qacc: Vec<(f64, f64)> = Vec::new();
    // Per domain, the waits of the runs that queued, idle-seated wakes left
    // out: the bucket's (wait sum, runs less idle hits), and its window.
    let mut dom_qqacc: Vec<(f64, f64)> = Vec::new();
    let mut dom_qwait_win: Vec<RawWindow<DEPTH_WIN>> = Vec::new();
    // Per domain, its CPUs' arrivals pooled, an idle CPU counting zero: the
    // stream the domain's burstiness and persistence lenses are built for.
    let mut dom_cnt_win: Vec<RawWindow<DEPTH_WIN>> = Vec::new();
    let mut dom_cacc: Vec<(f64, u32)> = Vec::new();
    // EVERY CPU THE MACHINE COULD HAVE, THE BOUND ON A CPU'S NUMBER: THE KNOB MAP
    // HOLDS A ROW FOR EACH, WHICH IS MORE THAN ARE ONLINE WHERE SOME ARE OFF.
    let nr_ids = sched.read_tuning_knobs_percpu().len().max(nr_cpus as usize);
    // EACH CPU'S DOMAIN BY ITS NUMBER, AS ITS OWN RING LAST REPORTED IT. None
    // UNTIL IT TICKS.
    let mut cpu_dom: Vec<Option<usize>> = vec![None; nr_ids];
    // LAST RING EPOCH DRAINED. 0 BEFORE THE FIRST DRAIN.
    let mut depth_cursor: u64 = 0;
    // EACH RING SLOT'S EPOCH AS THE LAST READ FOUND IT, AND WHETHER THE SLOT HAS
    // BEEN WRITTEN SINCE THE DRAIN LAST STARTED OVER. ONE WRITTEN BEFORE THAT HOLDS
    // A BUCKET OF ANOTHER WIDTH'S NUMBERING, OR OF A CPU THAT HAS GONE OFF.
    let mut ring_seen: Vec<u64> = Vec::new();
    let mut ring_live: Vec<bool> = Vec::new();
    // A HOTPLUG STARTS THE WINDOWS OVER AT THE NEXT DRAIN.
    let mut start_over = false;
    // THE BUCKET RATE, MEASURED. The ring's epoch advances once per bucket, so
    // the epochs between two drains over the time between them sets how many
    // samples WINDOW_SPAN_S holds.
    let mut span_epoch: u64 = 0;
    let mut span_at = std::time::Instant::now();
    let mut window_span: usize = DEPTH_WIN;
    let mut bucket_rate: f64 = 0.0;
    // EACH CPU'S RECENT DERIVED slice, batch AND rescue, FOR THE EVIDENCE BAND.
    let mut evidence: Vec<[RawWindow<EVIDENCE_TICKS>; 4]> = Vec::new();
    let mut prev_bp_h: f64 = 0.0;
    let mut prev_lambda_above: bool = false;
    // READ CURRENT tau SNAPSHOT FROM THE BPF-SIDE KNOB MAP. main.rs WROTE IT
    // ONCE AT TOPOLOGY DETECT; THE ADAPTIVE LOOP RE-READS SO TAU-SCALED REGIME
    // KNOBS AGREE WITH TAU-SCALED BPF INIT AT FIRST TICK AND EVERY REGIME CHANGE.
    let mut tau_ns = sched.read_tuning_knobs().topology_tau_ns;
    let mut pending_regime = regime;
    let mut regime_hold: u32 = 0;
    let mut tick_counter: u64 = 0;

    // QUIESCENCE GATE + ADAPTIVE-RARITY RETUNE STATE. The gate latches
    // a "frozen" flag from occupancy, corroborated by HVG-lambda and RQA-DET,
    // and the loop then skips the knob retune and write. When
    // not frozen, the retune interval stretches on sub-threshold deltas.
    let mut quiesce = tuning::QuiescenceState::new();
    let mut retune_interval: u32 = tuning::RETUNE_INTERVAL_BASE;
    let mut ticks_since_retune: u32 = 0;
    // THE REFILL TABLE, THE READINGS THE CROSSING IS WRITTEN FROM AND THE TICK OF
    // THE LAST ONE.
    let mut refill = RefillPairs::new();
    let mut refill_win: RawWindow<EVIDENCE_TICKS> = RawWindow::new();
    let mut refill_last: u64 = 0;
    let mut phi_candidate: u64 = 0;

    // APPLY INITIAL REGIME. scaled_regime_knobs RETURNS topology_tau_ns/codel_eq_ns=0;
    // OVERLAY THE LIVE BPF VALUES SO THE FIRST WRITE DOESN'T CLOBBER WHAT
    // write_topology_fields() PUT IN THE MAP. Mirrors the regime-change path below.
    let live = sched.read_tuning_knobs();
    let mut rk = scaled_regime_knobs(regime, nr_cpus, tau_ns);
    rk.topology_tau_ns = tau_ns;
    rk.codel_eq_ns = live.codel_eq_ns;
    sched.write_tuning_knobs(&rk)?;
    // COMMIT-ON-CHANGE BASELINE: the per-CPU knob set last written to the BPF
    // map. Updated here at init, on every regime-change write and on every
    // conditional write; the per-CPU fields drive the diff.
    let mut last_written: Vec<tuning::TuningKnobs> = vec![rk; cpu_dom.len()];

    while !shutdown.load(Ordering::Relaxed) && !sched.exited() {
        crate::watchdog::LOOP_HEARTBEAT.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(Duration::from_secs(1));

        if CpuTopology::poll_hotplug(sched, nr_ids, &mut last_online) {
            nr_cpus = last_online.len() as u64;
            tau_ns = sched.read_tuning_knobs().topology_tau_ns;
            // THE TOPOLOGY WRITE RESET EVERY LIVE FIELD TO THE NEW BASE AND
            // phi_base_ns TO 0, SO WHAT IS WRITTEN IS NOW THAT: THE NEXT RETUNE,
            // PULLED TO THIS TICK, RE-ASSERTS WHAT THE LAYER DERIVES. THE REFILL
            // POOLS WERE CLASSED ON THE OLD DOMAIN MAP AND RE-MEASURE FROM HERE.
            for (lw, k) in last_written
                .iter_mut()
                .zip(sched.read_tuning_knobs_percpu())
            {
                *lw = k;
            }
            retune_interval = tuning::RETUNE_INTERVAL_BASE;
            refill = RefillPairs::new();
            refill_win = RawWindow::new();
            phi_candidate = 0;
            // NOTHING OLD STAYS BEHIND. THE DOMAIN MAP AND THE BUCKET'S WIDTH ARE
            // THE NEW TOPOLOGY'S: EACH CPU'S DOMAIN, THE EVIDENCE AND THE FREEZE
            // START OVER HERE, THE WINDOWS AND THE DRAIN BELOW.
            cpu_dom.iter_mut().for_each(|d| *d = None);
            evidence.clear();
            quiesce = tuning::QuiescenceState::new();
            depth_cursor = 0;
            start_over = true;
        }

        // THE REFILL READING: THE RINGS' NEW RECORDS INTO THE TASKS' POOLS, THEN
        // THE PAIRED MEDIAN. A SPAN WITH NO READING RETIRES THE WINDOW AND THE
        // CANDIDATE, AND THE 0 WRITTEN NEXT CHARGES NO CROSSING.
        refill.ingest(&sched.read_refill_rings(), tick_counter);
        if let Some(r) = refill.reading(tick_counter) {
            refill_win.push(r.paired_ns);
            refill_last = tick_counter;
        } else if tick_counter.saturating_sub(refill_last) >= REFILL_SPAN_TICKS
            && !refill_win.is_empty()
        {
            refill_win = RawWindow::new();
            phi_candidate = 0;
        }

        // NODE WEIGHTS: EVERY RING SAMPLE SINCE THE LAST TICK, FROM THE BPF
        // RING, oldest first. The newest epoch any CPU has written is the
        // bucket still filling, so the drain stops short of it. A slot counts
        // for an epoch only when its epoch matches. A CPU that did not tick in a
        // bucket gives no depth sample and one that ran nothing gives no wait
        // sample, rather than a zero, since no samples is not an empty queue;
        // its arrivals are zero, which is exactly what an idle CPU received. A
        // domain's depth sample is the sum of its CPUs' lane depths over those
        // that ticked in the bucket. A cursor the ring has left behind
        // (first drain, a stalled loop, a hotplug that changed the bucket
        // width) starts the drain over from the oldest slot the ring still holds.
        //
        // THE NEWEST EPOCH IS SOUGHT AMONG THE SLOTS WRITTEN SINCE THE LAST READ. A
        // WIDER BUCKET NUMBERS ITS EPOCHS BELOW THE ONES THE RINGS STILL HOLD, AND
        // THE RING OF A CPU THAT IS OFF KEEPS ITS LAST ONES FOR GOOD: THE HIGHEST
        // EPOCH OF ALL WOULD STAND STILL THERE AND THE DRAIN WITH IT. A DRAIN THAT
        // STARTS OVER READS ONLY WHAT IS WRITTEN FROM THEN ON, AND THE WINDOWS
        // START OVER WITH IT: THEY HOLD BUCKETS IN A ROW, AND OF ONE WIDTH.
        let rings = sched.read_depth_rings();
        // THE EQUILIBRIUM THE QUEUED WAIT IS JUDGED AGAINST, IN US: THE ONE BPF
        // APPLIES FOR THE ONE WRITTEN.
        let eq_written = sched.read_tuning_knobs().codel_eq_ns;
        let eq_us_now = sched.read_oscillator_state().applied_eq(eq_written) as f64 / 1000.0;
        let span = DEPTH_RING_SLOTS as u64;
        let slots = DEPTH_RING_SLOTS as usize;
        if ring_seen.len() != rings.len() * slots {
            ring_seen = vec![u64::MAX; rings.len() * slots];
            ring_live = vec![false; rings.len() * slots];
        }
        let newest = rings
            .iter()
            .enumerate()
            .flat_map(|(i, r)| {
                r.slot
                    .iter()
                    .enumerate()
                    .map(move |(j, s)| (i * slots + j, s))
            })
            .filter(|&(k, s)| (s.ticks > 0 || s.runs > 0) && s.epoch != ring_seen[k])
            .map(|(_, s)| s.epoch)
            .max();
        let restart = newest
            .is_some_and(|n| depth_cursor == 0 || n <= depth_cursor || n - depth_cursor > span);
        for (i, r) in rings.iter().enumerate() {
            for (j, s) in r.slot.iter().enumerate() {
                let k = i * slots + j;
                ring_live[k] = s.epoch != ring_seen[k] || (ring_live[k] && !restart);
                ring_seen[k] = s.epoch;
            }
        }
        if restart || start_over {
            start_over = false;
            idle_win = RawWindow::new();
            wake_win = RawWindow::new();
            rqa_win = RawWindow::new();
            dom_win.clear();
            dom_wait_win.clear();
            dom_max_win.clear();
            dom_qwait_win.clear();
            dom_cnt_win.clear();
            dom_acc.clear();
            dom_qacc.clear();
            dom_macc.clear();
            dom_qqacc.clear();
            dom_cacc.clear();
            prev_dom_lag1.clear();
            span_epoch = 0;
            bucket_rate = 0.0;
            window_span = DEPTH_WIN;
        }
        let mut depth_occupied = false;
        if let Some(newest) = newest {
            let mut e = if restart {
                newest.saturating_sub(span - 1)
            } else {
                depth_cursor + 1
            };
            while e < newest {
                let idx = (e % span) as usize;
                dom_acc.iter_mut().for_each(|a| *a = (0.0, 0));
                dom_qacc.iter_mut().for_each(|a| *a = (0.0, 0.0));
                dom_macc.iter_mut().for_each(|a| *a = 0.0);
                dom_qqacc.iter_mut().for_each(|a| *a = (0.0, 0.0));
                dom_cacc.iter_mut().for_each(|a| *a = (0.0, 0));
                // THE MACHINE'S RUNS, IDLE HITS AND WAKES IN THIS BUCKET.
                let (mut b_runs, mut b_idle, mut b_wakes) = (0u64, 0u64, 0u64);
                for (i, r) in rings.iter().enumerate().take(cpu_dom.len()) {
                    let s = &r.slot[idx];
                    let here = s.epoch == e && ring_live[i * slots + idx];
                    if here {
                        b_runs += s.runs as u64;
                        b_idle += s.idle as u64;
                        b_wakes += s.wakes as u64;
                    }
                    if !here || (s.ticks == 0 && s.runs == 0) {
                        if let Some(c) = cpu_dom[i].and_then(|d| dom_cacc.get_mut(d)) {
                            c.1 += 1;
                        }
                        continue;
                    }
                    let d = r.domain as usize;
                    cpu_dom[i] = Some(d);
                    if d >= dom_acc.len() {
                        dom_acc.resize(d + 1, (0.0, 0));
                        dom_qacc.resize(d + 1, (0.0, 0.0));
                        dom_macc.resize(d + 1, 0.0);
                        dom_qqacc.resize(d + 1, (0.0, 0.0));
                    }
                    if d >= dom_cacc.len() {
                        dom_cacc.resize(d + 1, (0.0, 0));
                    }
                    dom_cacc[d].0 += s.wakes as f64;
                    dom_cacc[d].1 += 1;
                    if s.ticks > 0 {
                        dom_acc[d].0 += s.lane as f64 / s.ticks as f64;
                        dom_acc[d].1 += 1;
                    }
                    // The local DSQ counts: hand-offs and cuts wait there, and
                    // a waiter is a waiter whichever queue holds it.
                    depth_occupied |= s.own > 0 || s.lane > 0 || s.loc > 0;
                    dom_qacc[d].0 += s.wait_us as f64;
                    dom_qacc[d].1 += s.runs as f64;
                    dom_macc[d] = dom_macc[d].max(s.max_wait_us as f64);
                    dom_qqacc[d].0 += s.wait_us as f64;
                    dom_qqacc[d].1 += s.runs.saturating_sub(s.idle) as f64;
                }
                if dom_win.len() < dom_acc.len() {
                    dom_win.resize_with(dom_acc.len(), RawWindow::new);
                    dom_wait_win.resize_with(dom_acc.len(), RawWindow::new);
                    dom_max_win.resize_with(dom_acc.len(), RawWindow::new);
                }
                for (d, &(sum, n)) in dom_acc.iter().enumerate() {
                    if n > 0 {
                        dom_win[d].push(sum);
                    }
                }
                for (d, &(wsum, runs)) in dom_qacc.iter().enumerate() {
                    if runs > 0.0 {
                        dom_wait_win[d].push(wsum / runs);
                        dom_max_win[d].push(dom_macc[d]);
                    }
                }
                if dom_qwait_win.len() < dom_qqacc.len() {
                    dom_qwait_win.resize_with(dom_qqacc.len(), RawWindow::new);
                }
                for (d, &(wsum, queued)) in dom_qqacc.iter().enumerate() {
                    if queued > 0.0 {
                        dom_qwait_win[d].push(wsum / queued);
                    }
                }
                if dom_cnt_win.len() < dom_cacc.len() {
                    dom_cnt_win.resize_with(dom_cacc.len(), RawWindow::new);
                }
                for (d, &(arrivals, cpus)) in dom_cacc.iter().enumerate() {
                    if cpus > 0 {
                        dom_cnt_win[d].push(arrivals);
                    }
                }
                // A BUCKET NO CPU RAN IN GIVES NO IDLE SHARE, AND ITS WAKES ARE
                // ZERO, WHICH IS WHAT THE MACHINE RECEIVED.
                if b_runs > 0 {
                    let share = b_idle as f64 * 100.0 / b_runs as f64;
                    idle_win.push(share);
                    rqa_win.push(share);
                }
                wake_win.push(b_wakes as f64);
                e += 1;
            }
            depth_cursor = newest - 1;
            let now = std::time::Instant::now();
            let dt = now.duration_since(span_at).as_secs_f64();
            if span_epoch > 0 && newest > span_epoch && dt >= 0.5 {
                bucket_rate = (newest - span_epoch) as f64 / dt;
                window_span =
                    ((WINDOW_SPAN_S * bucket_rate).ceil() as usize).clamp(WINDOW_MIN, DEPTH_WIN);
            }
            span_epoch = newest;
            span_at = now;
        }
        idle_win.set_span(window_span);
        wake_win.set_span(window_span);
        for w in dom_win
            .iter_mut()
            .chain(dom_wait_win.iter_mut())
            .chain(dom_max_win.iter_mut())
            .chain(dom_cnt_win.iter_mut())
            .chain(dom_qwait_win.iter_mut())
        {
            w.set_span(window_span);
        }

        // CHAOS PRIMITIVES. ONE O(N^2) HVG PASS + ONE O(N^2) RQA PASS
        // PER WINDOW; BP IS O(N). RQA-DET READS THE SAME IDLE-HIT SHARE
        // AS HVG ON ITS OWN RQA_WIN WINDOW, AND rqa IS None UNTIL
        // RQA_MIN_SAMPLES BUCKETS HAVE FILLED IT.
        let (idle_lambda, _idle_hvg_s) = chaos::hvg_stats(&idle_win);
        let wake_bp_h = chaos::bandt_pompe_d3(&wake_win);
        let rqa = chaos::rqa_det(&rqa_win);

        // QUIESCENCE GATE. No queued work in any depth sample this tick, and
        // the pattern lenses that have a reading in band -> latch `frozen` and
        // skip the retune + knob write. The loop still ticks at 1 Hz; any
        // queued work or a lambda leaving the steady band thaws it on the
        // same tick, so a regime change and the gate compose without conflict.
        // Decided ahead of the graph, which it does not read, so a frozen tick
        // does not pay for a graph it will not use.
        let frozen = quiesce.update(idle_lambda, rqa, depth_occupied);

        // BUILD THE LIVE LOAD GRAPH. The knob derivation reads its domain
        // series. Built on a tick that uses it: an unfrozen one, or a regime
        // change below.
        let mut graph: Option<LoadGraph> =
            (!frozen).then(|| LoadGraph::build(&dom_win, &dom_wait_win, &dom_cnt_win, &cpu_dom));
        if let Some(g) = graph.as_mut() {
            if prev_dom_lag1.len() < g.dom_lag1.len() {
                prev_dom_lag1.resize(g.dom_lag1.len(), f64::NAN);
            }
            g.dom_rise = g
                .dom_lag1
                .iter()
                .zip(&prev_dom_lag1)
                .map(|(a, b)| a - b)
                .collect();
            prev_dom_lag1 = g.dom_lag1.clone();
            // THE LAST SECOND, IN BUCKETS AT THE MEASURED RATE, AND EACH DOMAIN'S
            // LONGEST WAIT OVER IT.
            let last_s = (bucket_rate.ceil() as usize).max(1);
            g.dom_tail = dom_max_win
                .iter()
                .map(|w| {
                    let n = w.iter().count();
                    if n == 0 {
                        f64::NAN
                    } else {
                        w.iter().skip(n.saturating_sub(last_s)).fold(0.0, f64::max)
                    }
                })
                .collect();
            g.dom_qwait = dom_qwait_win
                .iter()
                .map(|w| {
                    if w.is_empty() {
                        f64::NAN
                    } else {
                        chaos::mean(w)
                    }
                })
                .collect();
            g.eq_us = eq_us_now;
        }
        // THE OSCILLATOR, READ NOT RE-DERIVED. The BPF damped oscillator owns
        // codel_target_ns, and the retune below defers to it
        // (OscillatorState::responding).
        let osc = sched.read_oscillator_state();
        // BANDT-POMPE'S RISE THIS TICK, ONE HALF OF THE CHAOS CROSSING BELOW.
        let bp_delta = wake_bp_h - prev_bp_h;
        let mean_idle = chaos::mean(&idle_win);

        // THE CHAOS CROSSING, THE ADAPTIVE-RARITY "disturbed" SIGNAL BELOW.
        // CAPTURE IT BEFORE prev_lambda_above IS OVERWRITTEN.
        let lambda_above = idle_lambda >= chaos::HVG_LAMBDA_CHAOTIC_MIN;
        let chaos_crossing = (lambda_above && !prev_lambda_above) || bp_delta > 0.10;
        prev_lambda_above = lambda_above;

        // DETECT REGIME (CHAOS-DRIVEN + 2-TICK HOLD)
        let detected = detect_regime(mean_idle, idle_lambda, wake_bp_h);

        let mut regime_changed_this_tick = false;
        if detected != regime {
            if detected == pending_regime {
                regime_hold += 1;
            } else {
                pending_regime = detected;
                regime_hold = 1;
            }
            if regime_hold >= 2 {
                regime = detected;
                // REFRESH tau IN CASE HOTPLUG/TOPOLOGY CHANGED.
                // scaled_regime_knobs RETURNS topology_tau_ns/codel_eq_ns=0;
                // OVERLAY THE LIVE BPF VALUES (BOTH OWNED BY TOPOLOGY LAYER).
                let live = sched.read_tuning_knobs();
                tau_ns = live.topology_tau_ns;
                let mut rk = scaled_regime_knobs(regime, nr_cpus, tau_ns);
                rk.topology_tau_ns = tau_ns;
                rk.codel_eq_ns = live.codel_eq_ns;
                // Regime baseline, spread per CPU by the graph on the same
                // terms as the retune path below.
                let mut set = graph
                    .get_or_insert_with(|| {
                        LoadGraph::build(&dom_win, &dom_wait_win, &dom_cnt_win, &cpu_dom)
                    })
                    .derive_percpu_knobs(&rk);
                // THE MEASURED CROSSING IS NOT THE REGIME'S; IT CARRIES OVER.
                let phi = last_written.first().map_or(0, |k| k.phi_base_ns);
                set.iter_mut().for_each(|k| k.phi_base_ns = phi);
                sched.write_tuning_knobs_percpu(&set)?;
                last_written = set;
                regime_changed_this_tick = true;
                // SNAP THE ADAPTIVE-RARITY INTERVAL BACK TO BASE.
                retune_interval = tuning::RETUNE_INTERVAL_BASE;
                ticks_since_retune = 0;
            }
        } else {
            pending_regime = regime;
            regime_hold = 0;
        }

        // KNOB RETUNE: UNIFIED KNOB CONTROL
        // GATED BY !regime_changed_this_tick (a fresh regime already
        // wrote its baseline) AND !frozen (steady state -- stop the
        // machinery). When neither gate is set, the adaptive-rarity
        // counter throttles how often the retune actually fires.
        if !regime_changed_this_tick && !frozen {
            ticks_since_retune += 1;
            if ticks_since_retune >= retune_interval {
                ticks_since_retune = 0;
                // KNOBS COME FROM THE REGIME BASELINE, SPREAD BY THE GRAPH.
                // No expert weights, no loss pathways, no convergence window:
                // the baseline is a function of regime and tau, and per-CPU
                // slice pressure is a function of measured queue depth. Both
                // are computed this tick from this tick's data.
                let live = sched.read_tuning_knobs();
                let mut knobs = scaled_regime_knobs(regime, nr_cpus, tau_ns);
                knobs.topology_tau_ns = live.topology_tau_ns;
                knobs.codel_eq_ns = live.codel_eq_ns;
                // COMMIT-ON-CHANGE: only push when a field actually moved. The
                // BPF side reads the map unsynchronized, so skipping redundant
                // writes strictly reduces torn-read exposure. The diff runs on
                // the per-CPU set derived this tick against the per-CPU set last
                // written: compared on the base set, a function of regime and
                // tau alone, nothing moved inside a regime and the derivation
                // reached BPF only when the regime changed.
                //
                // EVIDENCE. Each derived field writes only when it moved from
                // what was last written by more than EVIDENCE_K times its own
                // spread over its recent derivations; a field inside its band
                // keeps the written value.
                //
                // DEFER THE RESCUE TO THE OSCILLATOR. While the BPF oscillator
                // is pulled below rest by rescues it is already correcting this
                // pressure on the rescue path; a rescue-threshold write now
                // would be a second controller on the same error, so that one
                // field holds its written value. Slice and batch are not the
                // oscillator's and write through.
                // An unfrozen tick built the graph; without one nothing moves.
                let set = match graph.as_ref() {
                    Some(g) => g.derive_percpu_knobs(&knobs),
                    None => last_written.clone(),
                };
                let deferring = osc.responding(live.codel_eq_ns);
                let mut cand: Vec<tuning::TuningKnobs> = if set.len() != last_written.len() {
                    evidence.clear();
                    set
                } else {
                    evidence.resize_with(set.len(), || std::array::from_fn(|_| RawWindow::new()));
                    set.iter()
                        .zip(&last_written)
                        .zip(evidence.iter_mut())
                        .map(|((d, lw), ev)| {
                            ev[0].push(d.slice_ns as f64);
                            ev[1].push(d.batch_slice_ns as f64);
                            ev[2].push(d.codel_thresh_ns as f64);
                            ev[3].push(d.standing_targets as f64);
                            let moved = |w: &RawWindow<EVIDENCE_TICKS>, dv: u64, lv: u64| {
                                let band = chaos::stdev(w).map_or(0.0, |s| EVIDENCE_K * s);
                                (dv as f64 - lv as f64).abs() > band
                            };
                            let mut c = *d;
                            if !moved(&ev[0], d.slice_ns, lw.slice_ns) {
                                c.slice_ns = lw.slice_ns;
                            }
                            if !moved(&ev[1], d.batch_slice_ns, lw.batch_slice_ns) {
                                c.batch_slice_ns = lw.batch_slice_ns;
                            }
                            if !moved(&ev[2], d.codel_thresh_ns, lw.codel_thresh_ns) {
                                c.codel_thresh_ns = lw.codel_thresh_ns;
                            }
                            if !moved(&ev[3], d.standing_targets, lw.standing_targets) {
                                c.standing_targets = lw.standing_targets;
                            }
                            if deferring {
                                c.codel_thresh_ns = lw.codel_thresh_ns;
                            }
                            c
                        })
                        .collect()
                };
                // THE CROSSING, ONE VALUE FOR EVERY CPU, ON BPF's RAIL AND THE SAME
                // EVIDENCE.
                phi_candidate = phi_base_candidate(&refill_win, phi_candidate);
                cand.iter_mut().for_each(|k| k.phi_base_ns = phi_candidate);
                let changed = cand.len() != last_written.len()
                    || cand
                        .iter()
                        .zip(&last_written)
                        .any(|(a, b)| tuning::knobs_differ(a, b));
                if changed {
                    sched.write_tuning_knobs_percpu(&cand)?;
                    last_written = cand;
                }
                let disturbed = chaos_crossing;
                retune_interval =
                    tuning::next_retune_interval(retune_interval, !changed, disturbed);
            }
        }

        tick_counter += 1;
        prev_bp_h = wake_bp_h;
    }

    // WHY THE KERNEL RECORDS THE SCHEDULER ENDED, AND WHETHER ON AN ERROR.
    Ok(sched.read_exit_info())
}
