// PANDEMONIUM TUNING TYPES
// PURE-RUST MODULE: ZERO BPF DEPENDENCIES
// SHARED BETWEEN BINARY CRATE (scheduler.rs, adaptive.rs) AND LIB CRATE (tests)

// REGIME THRESHOLDS (CHAOS-DRIVEN BANDS)
// THESE TWO THRESHOLDS DEFINE THE HIGH/LOW BANDS OF mean_idle_pct USED BY THE CHAOS-DRIVEN
// REGIME DETECTOR: BOTH ENTRY AND EXIT GO THROUGH THE SAME WINDOWED
// MEAN, AND THE HVG/BP PRIMITIVES DECIDE WHEN ORDER IS SUFFICIENT TO
// LATCH LIGHT OR HEAVY (OTHERWISE MIXED).

pub const HEAVY_ENTER_PCT: u64 = 10; // mean_idle <= THIS BAND -> CANDIDATE HEAVY
pub const LIGHT_ENTER_PCT: u64 = 50; // mean_idle >= THIS BAND -> CANDIDATE LIGHT

// REGIME PROFILES
// THE SLICE A NON-STANDING TASK STARTS FROM IN EACH REGIME, AHEAD OF THE tau CAP
// AND THE LOW-CORE CAP (scaled_regime_knobs), AND THE BATCH SLICE base_knobs HOLDS.

const MIXED_SLICE_NS: u64 = 1_000_000; // 1MS: TIGHT INTERACTIVE CONTROL
const LIGHT_SLICE_NS: u64 = 2_000_000; // 2MS: LITTLE CONTENTION, FEWER SWITCHES
const HEAVY_SLICE_NS: u64 = 4_000_000; // 4MS: SATURATED, WIDER FOR THROUGHPUT
const MIXED_BATCH_NS: u64 = 20_000_000; // 20MS: MATCHES LIGHT/HEAVY/BPF DEFAULT

// THE KNOB STRUCT AND ITS BASE VALUES
// base_knobs() IS THE SET A MACHINE STARTS FROM AND scaled_regime_knobs()
// SCALES IT TO THE REGIME, THE CPU COUNT AND tau. THE LAYER MOVES IT FROM THERE.

// TUNING KNOBS
// MATCHES struct tuning_knobs IN BPF (intf.h)

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TuningKnobs {
    pub slice_ns: u64,
    pub batch_slice_ns: u64,
    pub codel_thresh_ns: u64,
    // FIEDLER-DERIVED TOPOLOGY TIME CONSTANT, CAPACITY-AWARE IN N.
    // ZERO MEANS RUST HAS NOT YET WRITTEN tau; BPF USES THE PRE-FIRST-TICK
    // FALLBACK CONSTANTS UNTIL A NONZERO VALUE LANDS. WRITTEN BY RUST AT
    // TOPOLOGY DETECT AND ON HOTPLUG; READ BY BPF AT ANY CPU's NEXT TICK.
    pub topology_tau_ns: u64,
    // CODEL EQUILIBRIUM, A POSITION INSIDE THE TARGET BAND SET BY THE
    // SPECTRAL-GAP DEFICIT. CO-LOCATED WITH topology_tau_ns; SAME ZERO/WRITE/
    // CLAMP SEMANTICS.
    pub codel_eq_ns: u64,
    // WHAT A MOVE ACROSS AN L3 PAYS ON TOP OF BPF's BASE COST, AS THE LAYER
    // MEASURED IT: THE PAIRED REFILL (adaptive.rs RefillPairs), ON bpf_intf.rs's
    // [PHI_BASE_MIN_NS, PHI_BASE_MAX_NS] AS BOTH SIDES CLAMP IT. ZERO MEANS NO
    // READING: A CROSSING PAYS THE BASE COST ALONE, SO THE BPF ARM NEVER CHARGES IT.
    pub phi_base_ns: u64,
    // CoDel TARGETS A STANDING TASK MAY HOLD THE CPU FOR: task_slice's BOUND,
    // THE ONE THAT BINDS (batch_slice_ns SITS ABOVE IT AT EVERY WIDTH).
    pub standing_targets: u64,
    // A WAKER THAT BLOCKS WITHIN THIS OF ITS WAKES SEATS A PARTNER AS A SYNC
    // WAKER DOES (main.bpf.c waker_leaving). 0 = OFF, WHICH THE BPF ARM RUNS.
    pub waker_leave_ns: u64,
}

// intf.h's SLICE_STANDING_TARGETS, THE BASE BOTH ARMS RUN, AND SLICE_MIN_NS,
// THE FLOOR UNDER EVERY SLICE BPF GRANTS; bpf_intf.rs's TEST READS BOTH
// AGAINST THE HEADER.
pub const STANDING_TARGETS: u64 = 4;
pub const SLICE_MIN_NS: u64 = 100_000;

// THE DEPARTURE BOUND THE ADAPTIVE LAYER WRITES. On the captures the waker of a
// cross-L3 seat left its CPU within 25us on 99.6% of ipc's and 56-71% of
// frame's, and within it a seat on the waker's own CPU waits
// for nothing. intf.h's WAKER_LEAVE_NS, WHICH BPF JUDGES A SYNC WAKER BY ON BOTH
// ARMS; bpf_intf.rs's TEST READS IT AGAINST THE HEADER.
pub const WAKER_LEAVE_NS: u64 = 25_000;

impl Default for TuningKnobs {
    fn default() -> Self {
        Self {
            slice_ns: 1_000_000,
            batch_slice_ns: 20_000_000,
            codel_thresh_ns: 5_000_000,
            topology_tau_ns: 0,
            codel_eq_ns: 0,
            phi_base_ns: 0,
            standing_targets: STANDING_TARGETS,
            waker_leave_ns: 0,
        }
    }
}

impl TuningKnobs {
    // WHAT BPF APPLIES FOR A WRITTEN SET, ON intf.h's RAILS: EVERY SLICE IT
    // GRANTS FLOORS AT SLICE_MIN_NS, AND AN UNWRITTEN HOLD STANDS AT
    // SLICE_STANDING_TARGETS. THE REST IT APPLIES AS WRITTEN, AND phi_base_ns
    // RESOLVES IN BPF's tick() (main.bpf.c phi_cross_ns). THE LAYER
    // WRITES THIS, SO THE MAP HOLDS THE VALUE APPLIED.
    pub fn applied(&self) -> Self {
        let mut k = *self;
        k.slice_ns = k.slice_ns.max(SLICE_MIN_NS);
        k.batch_slice_ns = k.batch_slice_ns.max(SLICE_MIN_NS);
        if k.standing_targets == 0 {
            k.standing_targets = STANDING_TARGETS;
        }
        k
    }
}

// REGIME

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Regime {
    Light = 0,
    Mixed = 1,
    Heavy = 2,
}

// REGIME KNOBS

// THE BASE KNOB PROFILE.
//
// One profile for every regime. Only the slice differs by regime, and
// scaled_regime_knobs() sets it; the Adaptive Layer derives the slice and the
// batch ceiling from measured queue depth and traffic shape from there.
// codel_thresh_ns is the same in every regime: A default, which the layer
// moves per domain by persistence, the tail and critical slowing.
// The other fields start at zero or at their constants.
//
// What remains is a starting point the derivations move from. It is not a
// policy choice; it is the value a knob holds on a machine we have not measured
// yet.
pub fn base_knobs() -> TuningKnobs {
    TuningKnobs {
        slice_ns: MIXED_SLICE_NS,
        batch_slice_ns: MIXED_BATCH_NS,
        codel_thresh_ns: 5_000_000,
        topology_tau_ns: 0,
        codel_eq_ns: 0,
        phi_base_ns: 0,
        standing_targets: STANDING_TARGETS,
        waker_leave_ns: 0,
    }
}

// TAU-SCALED REGIME KNOBS
// CAPS DIMENSIONED AS Q16 FIXED-POINT MULTIPLIERS OF tau_ns. k_i CALIBRATED
// AGAINST THE 12C REFERENCE TOPOLOGY, WHERE tau IS 13.3MS:
//   SLICE_CAP:   0.15  -> 2.0MS
//   BATCH_CAP:   1.5   -> 20MS (Mixed ONLY)
//   SOJOURN:     0.15  -> 2.0MS, WHICH IS ITS CLAMP FLOOR
// PER-CAP CLAMPS ARE SAFETY RAILS.
const K_SLICE_CAP_Q16: u64 = 9830; // 0.15
const K_BATCH_CAP_Q16: u64 = 98304; // 1.5
const K_SOJOURN_Q16: u64 = 9830; // 0.15

#[inline]
fn scale_tau_u64(tau_ns: u64, k_q16: u64) -> u64 {
    ((tau_ns as u128 * k_q16 as u128) >> 16) as u64
}

pub fn scaled_regime_knobs(r: Regime, nr_cpus: u64, tau_ns: u64) -> TuningKnobs {
    let mut knobs = base_knobs();
    // THE REGIME'S PROFILE: THE SLICE A NON-STANDING TASK GETS, BEFORE THE tau
    // CAP AND THE LOW-CORE CAP BELOW.
    knobs.slice_ns = match r {
        Regime::Light => LIGHT_SLICE_NS,
        Regime::Mixed => MIXED_SLICE_NS,
        Regime::Heavy => HEAVY_SLICE_NS,
    };

    let slice_cap_tau = scale_tau_u64(tau_ns, K_SLICE_CAP_Q16).clamp(500_000, 8_000_000);
    let sojourn_tau = scale_tau_u64(tau_ns, K_SOJOURN_Q16).clamp(2_000_000, 6_000_000);

    knobs.slice_ns = knobs.slice_ns.min(slice_cap_tau);

    // LOW-CORE SLICE CAP. tau IS LARGEST AT LOW CORE COUNT (lambda_2 SHRINKS
    // AS CORES DROP), SO THE tau SLICE CAP ABOVE IS LOOSEST EXACTLY WHERE A
    // WIDE BATCH SLICE DOES THE MOST DAMAGE: ON 2-4 CORES THE HEAVY PROFILE'S
    // 4ms SLICE DENIES A LATENCY-SENSITIVE PROBE ACROSS MANY CONSECUTIVE
    // SLICES, PRODUCING THE 50-200ms LONG-RUN/MIXED P99 TAIL AT LOW CORE.
    // idle_pct READS LOW AT LOW CORE COUNT -- BECAUSE THE
    // BPF WARM-STAY/PER-CPU LANDING DELIBERATELY BYPASSES THE IDLE FAST PATH
    // -- SO THE REGIME FALSELY LATCHES HEAVY AND INHERITS ITS 4ms SLICE. THE
    // BPF BASELINE RUNS 1ms HERE WITH NO SUCH TAIL, AND THE LONG-RUN WORK
    // NUMBERS SHOW THE WIDE SLICE BUYS NO THROUGHPUT ON SO FEW CORES. CAP THE
    // SLICE TO THE MIXED VALUE AT <=4 CORES; 8C/12C (WHERE ADAPTIVE WINS AND
    // THE WIDER SLICE EARNS THROUGHPUT) ARE UNTOUCHED.
    if nr_cpus <= 4 {
        knobs.slice_ns = knobs.slice_ns.min(MIXED_SLICE_NS);
    }
    if matches!(r, Regime::Mixed) {
        let batch_cap_tau = scale_tau_u64(tau_ns, K_BATCH_CAP_Q16).clamp(10_000_000, 80_000_000);
        knobs.batch_slice_ns = knobs.batch_slice_ns.min(batch_cap_tau);
    }
    knobs.codel_thresh_ns = sojourn_tau;

    knobs
}

// REGIME DETECTION (CHAOS-DRIVEN)
// REGIME IS A FUNCTION OF:
//   - mean_idle_pct: WINDOWED MEAN OVER THE LAST N TICKS
//   - hvg_lambda:    HVG MEAN DEGREE OF THE idle_pct WINDOW
//   - bp_h:          BANDT-POMPE D=3 PERMUTATION ENTROPY OF THE WINDOW
// HYSTERESIS IS BUILT INTO THE WINDOW: SAMPLES MUST FLOW IN BEFORE THE
// MEAN MOVES. THE 2-TICK HOLD IN THE MONITOR LOOP STAYS AS ADDITIONAL
// SMOOTHING.
//
// LIGHT  := mean_idle HIGH  AND CHAOS-LOW (PERIODIC / IDLE-DOMINATED)
// HEAVY  := mean_idle LOW   AND CHAOS-LOW (PERIODIC / SATURATED)
// MIXED  := ANYTHING ELSE (REGIME IS UNSTABLE OR IN MID-BAND)
//
// THE chaos_low PREDICATE IS lambda < CHAOTIC_MIN OR bp_h < BP_H_HIGH.
// EITHER PRIMITIVE INDICATING ORDER IS ENOUGH; THEY MEASURE DIFFERENT
// THINGS (HOW FAR A SAMPLE SEES VS THE ORDER OF THREE IN A ROW), AND
// EITHER ONE KEEPS THE REGIME TO LIGHT/HEAVY INSTEAD OF MIXED.

pub fn detect_regime(mean_idle_pct: f64, hvg_lambda: f64, bp_h: f64) -> Regime {
    let chaos_low =
        hvg_lambda < crate::chaos::HVG_LAMBDA_CHAOTIC_MIN || bp_h < crate::chaos::BP_H_HIGH;

    if chaos_low && mean_idle_pct >= LIGHT_ENTER_PCT as f64 {
        Regime::Light
    } else if chaos_low && mean_idle_pct <= HEAVY_ENTER_PCT as f64 {
        Regime::Heavy
    } else {
        Regime::Mixed
    }
}

// OSCILLATOR STATE, READ FROM BPF
// The BPF damped-harmonic oscillator owns codel_target_ns. The Adaptive Layer
// reads it so nothing upstream re-derives a target the oscillator is
// already moving.
#[derive(Default, Clone, Copy, Debug)]
pub struct OscillatorState {
    pub codel_target_ns: u64,
    pub codel_target_floor_ns: u64,
    pub codel_target_max_ns: u64,
}

impl OscillatorState {
    // THE BPF IS RESPONDING WHILE ITS TARGET SITS BELOW ITS AT-REST ONE. The
    // oscillator rests at codel_eq clamped into its own window (codel_seed_ns,
    // the value the envelope parks it at exactly); rescues pull the target
    // below that and the spring restores it. No equilibrium written yet, or a
    // degenerate window: not responding.
    pub fn responding(&self, codel_eq_ns: u64) -> bool {
        if codel_eq_ns == 0 || self.codel_target_floor_ns >= self.codel_target_max_ns {
            return false;
        }
        self.codel_target_ns < self.applied_eq(codel_eq_ns)
    }

    // THE EQUILIBRIUM BPF APPLIES FOR A WRITTEN codel_eq_ns: apply_tau_scaling's
    // TWO COMPARES INTO THE OSCILLATOR'S WINDOW, IN ITS ORDER. ON A PART WHERE
    // tau NEARS 1ms THE WINDOW's 200us FLOOR SITS ABOVE THE WRITTEN VALUE. 0 IS
    // UNWRITTEN, AND WITH NO WINDOW READ BACK THE WRITTEN VALUE STANDS.
    pub fn applied_eq(&self, codel_eq_ns: u64) -> u64 {
        if codel_eq_ns == 0 || self.codel_target_max_ns == 0 {
            return codel_eq_ns;
        }
        let mut eq = codel_eq_ns;
        if eq < self.codel_target_floor_ns {
            eq = self.codel_target_floor_ns;
        }
        if eq > self.codel_target_max_ns {
            eq = self.codel_target_max_ns;
        }
        eq
    }
}

// QUIESCENCE GATE
// Latches a "frozen" flag telling the monitor loop the machine is steady. The
// loop still ticks at 1 Hz; the chaos sensors are the exit condition.
//
// FREEZE ON OCCUPANCY, NOT PATTERN. A pegged box pins idle_pct flat, and a
// flat window reads lambda ~2 and DET 1.0, both in band, so the chaos band
// alone froze a saturated loop on 54-74% of its ticks. Occupancy is the
// predicate: any depth sample this tick, seat, lane or local DSQ, above zero
// means work is waiting and the box is not steady. Zero is the boundary, not a
// tuned threshold. The pattern lenses then corroborate, each only where it has
// a reading: a lens below its validity floor drops out of the verdict rather
// than vetoing it.
pub const QUIESCE_ENTER_TICKS: u32 = 4;

pub struct QuiescenceState {
    in_band_streak: u32,
    frozen: bool,
}

impl Default for QuiescenceState {
    fn default() -> Self {
        Self::new()
    }
}

impl QuiescenceState {
    pub const fn new() -> Self {
        Self {
            in_band_streak: 0,
            frozen: false,
        }
    }

    // ADVANCE THE GATE ONE TICK. RETURNS THE LATCHED `frozen` FLAG.
    // `occupied` IS WHETHER ANY DEPTH SAMPLE DRAINED THIS TICK WAS ABOVE ZERO.
    // rqa_det IS None UNTIL RQA_MIN_SAMPLES BUCKETS HAVE FILLED ITS WINDOW, AND
    // WHILE None IT HAS NO VOTE.
    pub fn update(&mut self, hvg_lambda: f64, rqa_det: Option<f64>, occupied: bool) -> bool {
        let in_band = !occupied
            && hvg_lambda <= crate::chaos::HVG_LAMBDA_PERIODIC_MAX
            && rqa_det.is_none_or(|d| d >= crate::chaos::RQA_DET_STEADY_MIN);

        if in_band {
            self.in_band_streak = self.in_band_streak.saturating_add(1);
            if self.in_band_streak >= QUIESCE_ENTER_TICKS {
                self.frozen = true;
            }
        } else {
            self.in_band_streak = 0;
            self.frozen = false;
        }
        self.frozen
    }
}

// ADAPTIVE-RARITY RETUNE INTERVAL
// WHEN THE ORCHESTRATOR IS NOT FROZEN BUT A RETUNE PRODUCES ONLY A
// SUB-THRESHOLD KNOB DELTA, STRETCH THE INTERVAL BETWEEN RETUNES x1.5
// (UP TO A FORCED CEILING) SO THE LOOP CONVERGES TOWARD QUIESCENCE.
// ANY DISTURBANCE SNAPS IT BACK TO THE BASE INTERVAL.

pub const RETUNE_INTERVAL_BASE: u32 = 1;
pub const RETUNE_INTERVAL_MAX: u32 = 8;

pub fn next_retune_interval(cur: u32, sub_threshold: bool, disturbed: bool) -> u32 {
    if disturbed {
        RETUNE_INTERVAL_BASE
    } else if sub_threshold {
        // x1.5 STRETCH, BUT ALWAYS GROW BY AT LEAST 1 -- INTEGER x1.5
        // OF THE BASE INTERVAL (1) WOULD OTHERWISE STALL AT 1.
        let stretched = (cur.saturating_mul(3) / 2).max(cur + 1);
        stretched.clamp(RETUNE_INTERVAL_BASE, RETUNE_INTERVAL_MAX)
    } else {
        cur
    }
}

// COMMIT-ON-CHANGE: TRUE IFF THE TWO KNOB SETS DIFFER ON ANY
// FIELD THE ADAPTIVE LOOP DERIVES. topology_tau_ns / codel_eq_ns ARE EXCLUDED -- THEY
// ARE OWNED BY THE TOPOLOGY LAYER AND WRITTEN INDEPENDENTLY VIA
// write_topology_fields(); INCLUDING THEM WOULD SPURIOUSLY TRIP THE
// DIFF EVERY TICK THE LOOP OVERLAYS THEM.
pub fn knobs_differ(a: &TuningKnobs, b: &TuningKnobs) -> bool {
    a.slice_ns != b.slice_ns
        || a.batch_slice_ns != b.batch_slice_ns
        || a.codel_thresh_ns != b.codel_thresh_ns
        || a.phi_base_ns != b.phi_base_ns
        || a.standing_targets != b.standing_targets
        || a.waker_leave_ns != b.waker_leave_ns
}
