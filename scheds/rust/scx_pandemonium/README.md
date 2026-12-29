# PANDEMONIUM

A Linux kernel scheduler for sched_ext, built in Rust and C, PANDEMONIUM prices every scheduling decision in nanoseconds against a live service bound and adapts that bound in real time. There is no task classifier. Slice, placement, admission and preemption each read a measured quantity — service rendered, queue backlog, accrued wait — so the question at every site is what a task is owed rather than what class it belongs to. A damped harmonic oscillator drives CoDel-inspired stall detection with the literal RFC 8289 sojourn metric, resting at an equilibrium the machine's own Laplacian spectrum chooses. Resistance affinity (effective resistance from the Laplacian pseudoinverse of the CPU topology graph) provides topology-aware task placement for pipe/IPC storms. A migration potential Φ — R_eff priced against the queueing relief a move buys — prices the work steal and the warm hold, so a task crosses a cache boundary only when the wait it relieves outweighs the cache cost. Rust folds the distance terms into per-peer tables at topology detect and the kernel reads them with one indexed lookup — the computation in the Adaptive Layer, the application in the kernel. Every knob the Adaptive Layer ships is a function of a measurement — the depth of a cache domain's lanes, the shape of its arrivals and the persistence of its backlog — computed on the tick it is applied rather than learned over a convergence window.

A seat and a lane on every CPU and no shared queue, a per-queue clock judged by CoDel's control law, an R_eff work steal priced by how long a queue's head has waited, class-free DSQ routing, a wakeup preemption gate keyed on the pair ledger, a wait-admitted placement spill, a Φ-priced warm-stay home anchor, a sojourn selector keyed on the bare arrival stamp, a slice quantum priced in the same unit, regime- and depth-derived slice tuning and an off-tick unified sojourn bound.

See the [User Guide](https://github.com/wllclngn/PANDEMONIUM/blob/main/USER-GUIDE.pdf) for an introduction — the ideas behind PANDEMONIUM in plain language, and how to read what it prints.

PANDEMONIUM is included in the [sched-ext/scx](https://github.com/sched-ext/scx) project alongside scx_rusty, scx_lavd, scx_cosmos and the rest of the sched_ext family. Thank you to Piotr Gorski and the sched-ext team. PANDEMONIUM is made possible by contributions from the sched_ext, CachyOS, Gentoo, OpenSUSE, Arch, Ubuntu and NixOS communities within the Linux ecosystem.

## Performance

12 AMD Zen CPUs (Ryzen 5 3600), kernel 7.3.11-arch1-2, clang 23.1.7.

One pass per bench, EEVDF in the same run as PANDEMONIUM's two arms, which are the tree as it ships; the energy tables are three passes. Bold marks the best reading of a row, on every scheduler that ties for it. The box's desktop was in use beside the scale pass, and PRISM's report gives the other work on the box cell by cell: 23 to 38% of one CPU through all but two of EEVDF's cells at 2 cores, which read 66 and 106%.

### P99 Wakeup Latency (interactive probe under CPU saturation)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 1,202us     | 40us              | **37us**               |
| 4     | **10us**    | 15us              | 14us                   |
| 8     | **10us**    | 14us              | 14us                   |
| 12    | **11us**    | 18us              | 19us                   |

### Burst P99 (fork/exec storm under CPU saturation)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 1,137us     | 85us              | **30us**               |
| 4     | 1,777us     | **14us**          | 34us                   |
| 8     | 2,123us     | **15us**          | 46us                   |
| 12    | 350us       | **19us**          | 44us                   |

### Longrun P99 (interactive latency with sustained CPU-bound long-runners)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 1,278us     | 50us              | **29us**               |
| 4     | **15us**    | 17us              | 27us                   |
| 8     | 230us       | **22us**          | 23us                   |
| 12    | 69us        | **18us**          | 19us                   |

### Mixed Latency P99 (interactive + batch concurrent)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 1,312us     | **38us**          | 58us                   |
| 4     | 1,435us     | **14us**          | 15us                   |
| 8     | 530us       | 44us              | **42us**               |
| 12    | 32us        | 19us              | **17us**               |

### Deadline Miss Ratio (16.6ms frame target)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 20.06%      | **0.00%**         | 0.06%                  |
| 4     | 22.67%      | **0.00%**         | 0.06%                  |
| 8     | 18.44%      | 0.06%             | **0.00%**              |
| 12    | 18.67%      | **0.00%**         | **0.00%**              |

### App Launch (`fork()`+`exec()` under load, p99 us)

| Cores | EEVDF       | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-------|-------------|-------------------|------------------------|
| 2     | 3,368us     | 2,135us           | **1,995us**            |
| 4     | 3,067us     | 2,005us           | **1,687us**            |
| 8     | 3,620us     | 2,531us           | **2,474us**            |
| 12    | 3,781us     | 1,182us           | **849us**              |

### IPC Round-Trip by Primitive (12C, p50 / p99 us)

| Primitive | EEVDF          | PANDEMONIUM (BPF) | PANDEMONIUM (ADAPTIVE) |
|-----------|----------------|-------------------|------------------------|
| pipe      | **9 / 13**     | **9 / 13**        | 10 / 14                |
| socket    | 21 / 2,523     | **13 / 17**       | **13** / 18            |
| eventfd   | 11 / 16        | 13 / 26           | **9 / 13**             |
| sem       | 10 / 68        | 13 / 28           | **9 / 13**             |
| fanout    | **67** / 2,911 | 76 / **157**      | 77 / 161               |

### Fork/Thread IPC (`perf bench sched messaging -t -g 24 -l 6000`, 12C)

| Scheduler                | Time                | vs EEVDF  | IPC       | Cache Misses | CPU Migrations |
|--------------------------|---------------------|-----------|-----------|--------------|----------------|
| EEVDF                    | **15.534s**         | baseline  | **0.508** | **2.90G**    | 147.12K        |
| PANDEMONIUM (BPF)        | 15.737s             | +1.3%     | 0.482     | 3.42G        | 76.71K         |
| PANDEMONIUM (ADAPTIVE)   | 15.663s             | +0.8%     | 0.480     | 3.40G        | **43.12K**     |

### Energy Efficiency (`prism bench power`, 12C)

Three runs per (scheduler, workload): Each pass over the field loads every arm once, in an order turned by one each pass, and the box rests 30s before every run. montauk records each run: Package energy is the run's delta of its cumulative RAPL counter (`montauk_package_energy_joules_total`). Zen 2 (Ryzen 5 3600) exposes only `J_pkg` (no per-core or per-DRAM RAPL).

The `paced` workload runs the media bench's 144 fps paced scenario for 30s, its work per frame calibrated once on EEVDF before any arm loads: Fixed work at a fixed rate on a partly loaded box, where placement decides how many cores wake and how high clocks run. Its row carries J/frame beside the run's late-frame share and 1% low, so energy saved by missing frames reads on the same line.

EEVDF runs in the same pass as both arms, and `prism compare` reads each scheduler's three runs against the others': Bold marks a reading it names best, on every scheduler that ties for it, and a row it reads level carries none.

**Idle floor** (30s `sleep`, scheduler restlessness, the desktop's own work at a quarter of one CPU):

| Scheduler                | J_pkg       | Avg W      | Pkg temp |
|--------------------------|-------------|------------|----------|
| EEVDF                    | **710.10J** | **23.67W** | 56.3C    |
| PANDEMONIUM (BPF)        | 747.98J     | 24.93W     | 55.6C    |
| PANDEMONIUM (ADAPTIVE)   | 744.22J     | 24.81W     | 54.9C    |

Both arms draw 1.26W and 1.14W over EEVDF at the idle floor, 5.3% and 4.8%.

**Messaging** (the fork-thread bench's storm in threads, 57,600,000 messages):

| Scheduler                | Wall_s     | J_pkg         | J/message    | Pkg temp |
|--------------------------|------------|---------------|--------------|----------|
| EEVDF                    | **15.52s** | 978.71J       | 16.99uJ      | 72.4C    |
| PANDEMONIUM (BPF)        | 15.62s     | 978.68J       | 16.99uJ      | 71.4C    |
| PANDEMONIUM (ADAPTIVE)   | **15.56s** | 974.07J       | 16.91uJ      | 70.9C    |

Both arms draw EEVDF's watts and run the storm within 0.7% of its time, so a message costs what it costs under EEVDF.

**Paced** (the media bench's 144 fps scenario, 30s):

| Scheduler                | J_pkg       | Avg W      | J/frame      | Late %   | 1% low    | Pkg temp |
|--------------------------|-------------|------------|--------------|----------|-----------|----------|
| EEVDF                    | 845.14J     | 28.07W     | 195.73mJ     | 0.12     | 135.0     | 59.6C    |
| PANDEMONIUM (BPF)        | 840.88J     | 27.93W     | 194.74mJ     | **0.05** | **136.2** | 59.5C    |
| PANDEMONIUM (ADAPTIVE)   | 838.40J     | 27.85W     | 194.16mJ     | **0.04** | 136.0     | 59.3C    |

## Key Features

### Dispatch Waterfall

Every runnable task waits on one CPU. Each CPU has a seat, the per-CPU DSQ that wakes and handoff partners are placed on, and a lane, a second DSQ for its own requeues, and each carries a queue clock. No queue is shared, so the steal is the one path between CPUs. `sweep_bound_preempt` runs first on every dispatch and off the tick: It reads a rotating window of eight CPUs and forces one off its resident when its seat or its lane has waited past `lag_cap_ns`, so a CPU nobody calls `dispatch()` on is still bounded and NO_HZ_FULL cannot suppress it. Between ticks it also acts on the clock's own bound: A peer's seat past `codel_target_ns` gets a preempt paced by that seat's judge. Every preempt sent by a queue's clock, the tick's, the sweep's and a requeue's, is its CPU's one for that target: The seat's clock carries when the latest went there, for the seat or the lane, and a sender claims that stamp with one compare-and-swap before it sends. Two judges that read their queues in the same tick send one preempt, and a second no longer lands on the task the first brought in. None of them preempts a resident that has run under one target in its turn, whose start each CPU stamps in `running()`. A task that a higher scheduling class takes the CPU from keeps what its turn has run, so its first target is counted through the borrow and real-time work that keeps returning cannot hold a resident in its first target for good.

| Step | Source | Rule |
|---|---|---|
| **aged lane** | Own lane | Served first once it has waited past `codel_target_ns` and longer than the seat. Each such serve is a rescue event for the oscillator. A CPU that seated a handoff partner within one live target serves its seat first, until the lane passes `lag_cap_ns`. |
| **0** | Own seat | Cache-hot, no contention. |
| **1** | A peer's seat | One walk of the R_eff-ranked peer list [8], cross-domain peers included. A busy CPU walks at most once per CoDel target and takes a head that has waited `phi_base_cost_ns` plus the peer's distance share of one target, plus a hold of up to one target when the peer seated a pair within the last one, so a near steal does not split it. A CPU about to idle (`would_idle`) walks every time, over the whole rank, and pays the base cost and that hold, never the distance. A head across an L3 owes either of them the crossing the Adaptive Layer measured as well, once it has a reading. |
| **2** | Own lane | Its own requeues, whatever their age. Once a tau a peer's lane that has waited longer goes first (see below). |
| **3** | A peer's lane | The same walk at the same prices, with three differences. A lane owes no pair hold. A lane whose head is a task a cut has just taken off its CPU is priced on that task's own wait, since the lane's clock reads the older work behind it. And a CPU about to idle pays the distance again past a busy CPU's budget, so a far lane keeps its hogs. A lane taken past the target is a rescue. |
| **keep-prev** | KEEP_RUNNING | `prev` still wants the CPU and nothing was dispatched. |

Where a CPU serves its own lane, at the aged-lane step and at step 2, a peer's lane may go first (`lane_level()`): The CPU asks its peers' lanes on the steal's walk and at its prices with its own lane's wait added to the bar, so a peer's head that has waited longer than its own by more than the move costs runs here now and the own lane is served next. It asks once a tau (`lane_level_ns`, on `lag_cap_ns`'s rail) and only while its own lane holds a waiter, whether or not a task moves, which keeps a task from crossing back and forth every turn. Without the ask no move between two lanes that each held a waiter was ever priced: Five tasks that never sleep on two CPUs stayed three and two, a third of a CPU each for the three and half each for the two.

One task moves into the local DSQ per dispatch: The kernel runs a local task without calling `dispatch()`, so a second would wait out the first's slice on a queue no clock reads. The aged-lane step is load-bearing. Without it a CPU kept busy by its seat never visits its own requeues, and a workqueue worker starves there until the scx watchdog fires. The move happens inside the walk, so a steal lost to a racing CPU walks on to the next qualifying peer.

### Placement

**select_cpu** walks one ladder, top to bottom:

- A sync wake inside a pair, where the wakee's ledger and the waker's agree (`pair_wake`), is seated on the waker's own seat, on one cache domain as on several. So is a sync wake from any waker that has blocked within 25us of each of its last eight wakes (`waker_leave_ns` on the Adaptive arm, the constant `WAKER_LEAVE_NS` on the BPF arm), where no CPU the wakee may use is idle. The wakee's own ledger is not asked there: A producer that writes to its workers in turn and blocks on their answers is no worker's pair and is woken by each worker in turn, yet every one of them blocks at once, so each wakee runs on its waker's CPU in place of waiting out a resident elsewhere. The waker is about to block and its own STEP 0 takes the wakee, so the kick is IDLE when the seat is the waker, and PREEMPT only when the spill moved it and the wake may cut. On the Adaptive arm a wake that is not sync takes the same seat when the wakee's ledger reads the waker as its handoff partner, that waker has blocked within `waker_leave_ns` (25us) of each of its last eight wakes and the wakee runs there next: Nothing waits on that seat and the lane is within `lag_cap_ns`. Anywhere else it cuts in, as on the BPF arm. A `fanout_wake`, which is never sync, never takes the seat.
- With no CPU it may use idle, a wake that may cut and whose own CPU, the one it last ran on, is held by a task that never sleeps stays home (`own_seat()`): select_cpu returns that CPU undispatched and enqueue seats it there by the cut, with no search. A move would save it no wait, interrupt another task and leave its cache behind. Where a task that sleeps holds the CPU, often one that cut in there itself, the wake is placed by the rungs below, so workers do not pile up on one CPU.
- Otherwise the wakee is anchored on its last CPU (a fresh fork on its parent's) and the R_eff walk takes the anchor if it is idle, else the nearest idle CPU in R_eff order. An idle seat with nothing queued takes the wakee straight onto its local DSQ, and a wake that may cut a busy seat cuts (see Wakeup Preemption).
- Only when the walk finds no idle CPU does an uncongested home hold a task here, and then a handoff partner or a task yet to run since it last woke, a fresh fork among them: select_cpu returns it undispatched, and enqueue's TIER 0 seats it with a preempt-priced kick. `runnable()` marks the wake after select_cpu has run, so any other wake goes on to the last rung and is held by TIER 0 in enqueue.
- Last, the topology-blind `scx_bpf_select_cpu_dfl`, asked without the sync flag. With the flag it calls the waker's own CPU idle for a sync wake whose waker has nothing queued, and the wakee would sit behind a waker that runs on and count as an idle hit.

Every seat is the same four steps in one function, `seat_task()`: Hand off to a claimed idle CPU with an empty queue, cut if the wake may and the seat is its own per-CPU queue, else insert in deadline order, then record the arrival on that queue's clock and kick only what was queued.

**enqueue**:

- **Home, ahead of the tiers**: A wake that may cut and whose own CPU a task that never sleeps holds (`own_seat()`) asks every node for an idle CPU it may use. With none it cuts in on its own CPU with no search, and where one is found it takes that one as at TIER 1.
- **TIER 1, idle CPU**: An R_eff walk from `last_cpu` for an idle CPU. The task goes on that CPU's seat, and the kicked CPU is the one that dispatches it.
- **TIER 0, warm-stay**: Reached only when the walk found no idle CPU, and ahead of the two searches below. The anchor keeps the task while its seat's wait is within `codel_target_ns` plus its nearest-peer hold. A wakeup anchors on `home_cpu`, a fixed point set on its first run, so the pull is self-limiting; a requeued handoff partner anchors on `last_cpu`, and one that a cut has just taken off its CPU is held only where it runs next. Kthreads are excluded, and a wake that may not cut is not held: It takes an idle CPU anywhere on the node first.
- **The rest of its L3, then the node**: The walk's budget is set by tau and stops short of a large L3's edge, at three CPUs of twelve. Before a task leaves its L3 every other CPU of it is asked, nearest first, and only then is any idle CPU on the node taken, a pick that ignores distance. A machine with one L3 goes straight to the node.
- **TIER 2, warm anchor**: A wakeup, or a handoff partner that no cut has just taken off its CPU, goes to its last CPU's seat, or to the nearest R_eff sibling in the same cache domain that would admit it when that seat's wait is over one live target. A wake that may not cut first looks for a resident that never sleeps (see Wakeup Preemption).
- **TIER 3, own CPU**: Everything else stays on the CPU it is on, a plain requeue on that CPU's lane and a wake with no warm CPU to anchor on its seat, with a priced kick. A requeue on the CPU running the enqueue gets none, since that CPU reaches `dispatch()` on its own. A task that a cut has just taken off its CPU, a handoff partner like any other, goes to the head of the lane (see Wakeup Preemption).

Admission is a wait in nanoseconds. A seat admits while its queue's wait plus its resident's remaining slice is under one live CoDel target, so the wait a task inherits on arrival is bounded by one target plus the single demand that may overshoot it. A spill moves a wakee only to a peer in the same cache domain that would admit it with the base cost of a move to spare, so a move needs a gap and not a tie, and a spill never crosses an L3.

### Wakeup Preemption

`wake_cuts()` decides whether a wakeup may preempt the running task. A wake that may cut goes onto its seat's local DSQ and the seat is sent a PREEMPT kick: The kick zeroes the resident's slice, the seat reschedules, and the kernel drains the local DSQ before it asks `dispatch()`, so the wake runs ahead of anything on the seat's per-CPU DSQ. A sync wake is a handoff from a waker about to block. Inside a pair it cuts: The wakee's ledger reads the waker as its handoff partner and the waker's own last eight wakes were all of this task (`pair_wake`). From any other waker it is one of many a producer fans out, and it waits: Every worker of one producer reads that producer as its partner, so the wakee's side alone cannot tell them apart. Where its waker does block at once and no CPU is idle it is seated on that waker's CPU in `select_cpu` (Placement) and runs there once the waker has blocked. A futex wake is never sync, so the waker's own ledger reads the fan-out: A non-sync wake of a thread of the waker's own process, from a waker whose last wakes went to other pids, waits too. A fork wake always cuts, and so does a timer's or an interrupt's unless the task it interrupts is a thread of the woken task's own process whose last wakes went to other pids: That one reads as the thread's fan-out, and waits.

A wake that may not cut skips TIER 0 and takes an idle CPU through TIER 1, the rest of its L3 or the node. With none idle it is seated at TIER 2 and waits in order behind the resident, which may be the work it serves, with one exception: A resident that has kept running through its last eight stops and has had its first target in this run serves no wake, so the wake walks its cache domain in R_eff order for such a resident and takes that seat by the cut.

A cut never preempts its own wakee. When the seat reschedules before the cut's kick lands, the kick zeroes the wakee's own slice; a requeue within 50us of a cut, on the CPU it was cut onto, returns to that CPU's local DSQ with its slice and no new kick, once per cut.

The task a cut takes off its CPU runs on ahead of the requeues that wait there. Taken off within one live target of the cut, and with under one of service since it woke, it goes to the head of that CPU's lane, whoever wakes it, and the lane is judged by the longer of its clock and that task's wait. A handoff partner keeps the seat instead where nothing stands on it and the lane is within `lag_cap_ns`: A seat that has just taken a partner is served first for one live target.

A requeue preempts only once its wait has passed one target plus its seat's nearest-peer penalty, paced per seat by the queue judge below.

**Pair ledger**: `same_waker_runs` counts consecutive wakes from one waker pid, and past `PAIR_OBS_MIN` (8) the task is a handoff partner. It is keyed on the waker's identity rather than a CPU, so the count does not decay when the pair migrates, and nobody qualifies at load time. The waker's side, `last_wakee_pid` and `same_wakee_runs`, counts a task's consecutive wakes of one pid: A 1:1 exchange climbs it, and a producer waking its workers in turn resets it on every wake, which the wakee's side cannot see because every worker reads the producer as its partner. A sync wake is a pair's only where both sides agree (`pair_wake`), and `wake_cuts()` and the seat on the waker's CPU both ask it.

### Queue Clock

Each seat and each lane carries one cache line, `queue_clock`, holding arrivals, departures, the latest departure's sojourn, the last progress time and the judge's state. A task records which queue it is on, and `running()`, `quiescent()`, `exit_task()` and a re-insert record its departure. A queue is empty when arrivals equal departures, which no drain can erase.

- `queue_wait()` is the latest departure's sojourn plus the time since last progress. Queues are oldest-first, so the head arrived no earlier than the last task to leave and the sum bounds its wait. A wake that cuts in never stands in the queue and is never written on its clock. Every reader of a wait uses it: The steal, the aged-lane serve, the tick and the sweep.
- `seat_wait()` is a seat's full wait, its queue's wait plus what its resident has left of its slice, capped at `lag_cap_ns`. A CPU running one task with an empty queue is not a free seat, so admission, the spill and warm-stay read this one.
- `queue_act()` decides every action on a wait, acting once the wait passes a bound. At the paced sites, the requeue preempt, the tick's lane preempt and the sweep's act between ticks, each act schedules the next at pace / √acts while the wait stays above the bound, and the count resets when it falls below. A paced site whose CPU has had its one preempt of the target does not ask, so it counts no act. That is CoDel's control law [5][6], with √ from a 65-entry integer table and the count capped at 64.

The sojourn is RFC 8289's metric [6]. `task_ctx.wait_since` is stamped on the first insert after a run, preserved across requeues and cleared in `running()`, which records `now − wait_since` as the queue's departure sojourn.

### Sojourn Selector

There is no weighted virtual time and no warp. `task_deadline()` returns `wait_since` and nothing else, so every DSQ is ordered oldest-first and the longest-waiting task is served first. A task passed over N times keeps its original claim, so a starving task rises on its own as the clock moves under a stationary base.

The latency bound is admission's, not the ordering's. Ten versions of ordering arithmetic (start tags, attained-service credits, back-dated warps) all measured null, because reordering a work-conserving queue does not change how much work completes.

### CoDel Target: A Damped Harmonic Oscillator

`codel_target_ns` is the bound every site above prices against, and it follows the damped harmonic oscillator equation:

```
ẍ + 2γẋ + ω₀²(x − c_eq) = F(t)
```

Damping is Butterworth-optimal (ζ ≈ 0.707) [12]: The flattest response available, which settles sooner than critical damping at the cost of one bounded ~4.3% overshoot on the way back from an impulse.

**Feedback**: The impulse is the rescue count, every lane served after it waited past the target, by its own CPU or by a thief. A seat served late is not one: The rescue measures the backlog of work that already ran and was put back. Each tick on CPU 0 applies impulse, spring and damping, caps velocity and integrates. The target rests at `c_eq` when quiet, descends on rescue events and returns damped. Every timing constant scales from τ, so a topology change preserves the damping ratio.

**Equilibrium**: `c_eq` is a position inside the working band, set by the normalised spectral-gap deficit, how much worse the topology's bottleneck is than its typical connectivity, read from eigenvalues already computed at topology detect. A machine whose cuts are all alike gets the tightest tolerance; one with a genuine bottleneck gets a looser one. Because it is a position, it needs no clamp, and the spring pushes in both directions.

**Idle quiescence envelope**: An energy reservoir built from values the recompute already maintains drives the recompute cadence down as the oscillator contracts. Below a release threshold it recomputes every fourth tick; below a park threshold, a factor of two lower, it pins the target at its closed-form fixed point, freezes the velocity integrator and stops the arithmetic. A rescue event, the equilibrium moving or a 1024-tick heartbeat triggers a full recompute in the same tick, and a wake arriving into a parked controller unparks it from `runnable()` and kicks CPU 0, before any dispatch prices against the target, so every burst begins from the same controller state.

### Tick

- **Lane**: Once the CPU's own lane has waited past `codel_target_ns`, the CPU preempts its resident so `dispatch()`'s aged-lane step serves it, paced by the lane's judge to one preempt per bound and, with every other preempt a clock sends that CPU, to one per live target and to a resident that has run one. A CPU carrying a live handoff pair answers to `lag_cap_ns` instead, as the aged-lane step does: The pair keeps the CPU busy, and a kick at the target would cost it a tick and usually its CPU.
- **Coarse net**: `codel_thresh_ns` is checked on the CPU's own seat and on a rotating scan of four other CPUs per tick, which reaches CPUs whose own tick has stopped.
- **Per-CPU band**: The resident yields once its own seat's wait passes `codel_target_ns`, with no class exemption. Each CPU decides from its own queue clock, so there is no global token to race over.

sched_ext sits below the RT and deadline classes and is handed only `SCHED_NORMAL`, `SCHED_BATCH` and `SCHED_IDLE`, so a `SCHED_FIFO` or `SCHED_RR` thread never reaches these ops. Two `SCHED_FIFO` threads held against a live scheduler for 48 seconds produced zero arrivals across 49 samples.

### Starvation Bounds

Two bounds sit under the waterfall, both per CPU. The tick preempts a CPU's own resident once its lane or its seat has waited one live target. Beneath it `sweep_bound_preempt` forces a CPU back into `dispatch()` once either queue has waited past `lag_cap_ns`, `clamp(K_LAG_CAP × τ, 8ms, 80ms)`, ~13.3ms at the 12C reference, from any other CPU's dispatch, so the bound does not wait on the held CPU's own tick. Each dispatch looks at eight CPUs, a window that moves on by one about every millisecond, so the sweep may come to a CPU up to 4ms after its bound at 12 CPUs and 59ms at 64; a CPU whose own tick runs is preempted by that first. A CPU sent a preempt within the last live target is not sent another, and one whose resident has run under one target in its turn is sent none until it has, so the sweep may also come up to one target after the tick's and one more after a resident that has just come in. A task displaced by a live handoff pair waits up to that bound.

### Topology and Distance

**Resistance affinity**: The CPU topology is modeled as a weighted electrical network, SMT and L2 siblings conducting strongly and cross-socket links weakly. The Laplacian pseudoinverse gives all-pairs migration costs through every path in the graph, and `R_eff(i,j)` is a true metric satisfying the triangle inequality [1]. R_eff is proportional to expected round-trip time for work between CPUs [2], so minimizing it between pipe partners minimizes cache-line transfer cost [1][3][4]. Up to 24 CPUs R_eff is first taken exactly, as the ratio of spanning 2-forests to spanning trees [21] by integer-preserving elimination [22], and from the pseudoinverse where the integers overflow. Per-CPU ranked peer lists, nearest cache rung first and R_eff inside a rung, are folded into a BPF map at detect, with sentinels marking unused slots so loops early-exit on small machines. The idle search spends its budget only on CPUs the task may run on, so a narrow affinity mask does not use it up.

**Cache domains** are cut from the cache graph, a min-conductance cut [19] along the Fiedler vector [20] of the weighted Laplacian built from the cache groups sysfs reports, with every L3 kept whole, so the same graph that draws the boundary gives every pair of CPUs a distance. The steal and the warm hold price a crossing; the placement spill and the sleepless walk stay inside a domain.

**Migration potential (Φ)**: R_eff ranks candidate CPUs; Φ prices a move against the queueing relief it buys. Rust folds the distance terms into per-peer tables at topology detect, and BPF reads them with one indexed lookup:

- `reff_frac` is R_eff's excess over the nearest pair as a Q16 fraction of the span: The nearest peer is 0 and the most distant 65536, and every peer is 0 when all pairs are equidistant, as on a 2-core part with one L3. Multiplied by `codel_target_ns`, it is the steal's distance price and warm-stay's hold, so an SMT sibling is relieved at the base cost and the farthest peer one target later.
- `reff_value` is R_eff scaled to τ against the most distant pair and capped at twice the CoDel equilibrium, about 1.1ms at the 12C reference. The requeue preempt adds its seat's nearest-peer value to the one target a requeue must have waited.
- `domain_phi` is the min-conductance cut price between a CPU and each ranked peer, read by the steal's pair hold.

Under all three sits `phi_base_cost_ns`, the cost of any move at all: 0.0005 τ within 5-100us, 6.7us at the 12C reference. It is the wait a queue's head must show before even an idle neighbour takes it, and the margin a spill's target must have to spare. A steal across an L3 pays on top of it the refill the Adaptive Layer measured for that crossing (`phi_base_ns`, 5-100us), which the BPF arm, with no layer, never charges.

An idle cross-domain core is still taken freely; what Φ removes is the cheap cross-domain steal that thrashes L3 for marginal queueing gain.

### No Task Classifier

There is no task class and the dispatch key takes no class input. Slice, placement, admission and preemption each read a measured quantity in nanoseconds against the live CoDel target (service rendered, queue backlog, accrued wait), so the question at every site is what a task is owed rather than what it is. Two flags say what a task is, and neither orders a queue. `PF_WQ_WORKER` is read at one site: It carries a 1.5× multiplier on the nice weight that widens the standing slice ceiling. `PF_KTHREAD` is read at three: A kernel thread takes no warm stay, its runs are held out of the crossing the Adaptive Layer measures, and a softirq's wake served while one runs is read as the interrupt's.

### Adaptive Control Loop

The Rust control plane derives every knob from a measurement rather than a search. A derived knob is correct on the tick it is computed; a learned one is correct several convergence windows later and only if the regime holds still that long.

| Sensor | Primitive | Drives | Because |
|---|---|---|---|
| **regime** | HVG mean degree, Bandt-Pompe entropy and the idle share | the base slice | Light 2ms, Mixed 1ms and Heavy 4ms, under the τ cap (0.15 τ within 0.5-8ms) and a 1ms cap at 4 CPUs or fewer. The BPF arm holds Mixed's |
| **depth** | mean depth of the domain's lanes | the slice of every CPU in that domain | A domain deeper than the machine's mean slices shorter, down to half, so it drains; a shallower one keeps the base slice, never longer, since a longer slice only lengthens the wait of the next arrival |
| **traffic shape** | Kim-Jo burstiness [13][14] of the domain's arrivals | the batch ceiling | Paced arrivals shorten the standing ceiling, up to half, since a long hold stands against work that is queued; bursty arrivals lengthen it by up to half, so a clump drains in fewer cuts |
| **persistence** | Veitch-Abry Hurst [15] of the domain's lane depth | the rescue threshold | A queue deep on a persistent domain will still be deep, so rescue sooner. A mean-reverting one asks for a later rescue, which the tail's step takes back wherever it has a reading. Centred on H = 0.5 |
| **tail** | the longest wait of the last second | the rescue threshold | Where the tail reaches past the base threshold the domain is rescued sooner in proportion, down to half. It only lowers |
| **critical slowing** | rise of the queue clock's ranked lag-1 autocorrelation [16][17] | the rescue threshold | A domain that recovers more slowly than a tick ago is nearing a tail: Silent while the rise is noise, toward half as it reaches twice the one-sided 5% point. It only lowers |
| **queued wait** | mean wait of the domain's queued runs | the standing hold | A domain whose queued runs wait past the CoDel equilibrium lets a standing task hold the CPU for fewer targets, from four down to two. It never lengthens |

The rescue threshold written is the least of persistence's, the tail's and critical slowing's.

- **One loop, zero mutexes**: A 1-second loop on the main thread reads each CPU's depth ring and refill ring and writes knobs BPF picks up on the next scheduling decision. The program's two other threads write no knob: The watchdog, which aborts once the loop has not advanced for 10 seconds, and the signal handler's. Relating CPU *i* to CPU *j* is what BPF structurally cannot do, so the spatial dimension is the reason the loop exists.
- **Depth ring**: Each CPU's tick adds the depth of its seat, its lane and its local DSQ into a per-CPU ring of 512 slots, one slot per bucket of a shared time grid, and `running()` adds each run it starts: Whether it ended a wake, whether `select_cpu` seated that wake on an idle CPU, the queue wait it ended and the shortest and longest wait of the bucket. A bucket is a quarter of the oscillator's damped period, π·2^damp ticks (6.28ms at the 12C reference), so the sensors sample four times per oscillation of the controller they defer to. The loop drains every finished bucket into windows that span 1.608s at every width, 64 to 256 samples.
- **Chaos primitives** (`chaos.rs`, pure Rust, raw windows, no EWMA): HVG mean degree λ [10] reads the idle-hit share of each bucket's runs and Bandt–Pompe D=3 permutation entropy [9] its wakes, one machine-wide sample per bucket, and with the mean idle share they set the regime. RQA determinism [11] reads the newest 64 buckets of the same share and corroborates the quiescence freeze. Burstiness reads each domain's arrivals per bucket and Hurst its lane depth, each priced by how full its window is.
- **Live load graph**: Each cache domain's series over the last window: Its lane depth, its queue clock, the wait of the tasks its CPUs ran and its arrivals. The knobs derive per cache domain, from its CPUs' pooled series, and are written per CPU.
- **Write on evidence**: A derived slice, batch ceiling, rescue threshold or standing hold is written only when it has moved from the value last written by more than twice its own spread over its last 16 derivations. While the BPF oscillator's release point sits below rest it is already correcting the pressure, so the rescue threshold alone holds its written value; the slice, the batch ceiling and the standing hold write through. Every set passes through one clamp, so the map holds what BPF applies.
- **One controller on the rescue signal**: The oscillator owns `global_rescue_count` and nothing else adapts on it.
- **Quiescence freeze**: The loop latches frozen and skips the retune only after four ticks in a row in which no depth sample, seat, lane or local DSQ, held a waiting task and the pattern lenses that have a reading sat in their steady band. Zero is the boundary, so a saturated box never freezes and an idle one can.
- **The crossing, measured**: The refill a cross-L3 wake costs a task, read every tick by pairing each task with itself, is written at each retune on the same evidence as the other knobs. It is what a steal across an L3 pays on top of τ's base cost.

### Core-Count Scaling

All timing constants scale from `tau_ns = TAU_SCALE_NS / √(λ₂ · N)` [7], the geometric mean of connectivity `1/λ₂` and capacity `1/√N`, so a well-connected but core-starved topology loosens instead of tightening. The 12C reference is τ ≈ 13.3ms (λ₂ = 12, N = 12). Both are taken over the CPUs that are online, so a part with CPUs off is scheduled as the smaller part it is: This box reads 40ms at 2 and at 4 CPUs, 20ms at 8 and 13.3ms at 12. The CoDel floor, ceiling and equilibrium, the starvation bound, the base cost of a move and the spill and idle-search budgets all fall out of τ with safety-rail clamps, so a machine with a different topology gets different numbers by construction. The tick's four-CPU scan budget is the one count, taken from `nr_cpu_ids` directly.

- **Low-core slice discipline**: τ is largest at low core count, so the τ slice cap runs loosest exactly where a wide slice hurts most. The slice is capped to 1ms at `nr_cpus ≤ 4`; 8C and 12C keep the τ-scaled width.
- **CPU hotplug**: The scheduler is built over the CPUs that are online. Rust lists them at start, asks once a second whether they have changed, and then solves the topology again and writes the new τ and equilibrium. `cpu_online` and `cpu_offline` clear the τ snapshot, so any CPU's next tick derives the τ-scaled constants again from the knobs as they stand and once more when the new ones are written; `cpu_offline` also resets the oscillator's feedback. A CPU that is off holds nothing: `cpu_offline` moves what waits on its seat and its lane to the kernel's global queue, a task that would be seated there goes to the global queue instead, a task whose `home_cpu` is off takes the CPU it last ran on, and the sweep moves a task it still finds on such a queue and sends that CPU no kick.
- **Verifier-safe**: No floats in the BPF path, integer-only arithmetic throughout, and shared state through GCC `__sync` builtins.

## Architecture

```
pandemonium.py           Build/install/benchmark manager (Python)
pandemonium_common.py    Shared infrastructure (logging, version and commit, build,
                           the scx catalog profiles)
export_scx.py            Automated import into sched-ext/scx monorepo
src/
  main.rs              Entry point, CLI, scheduler loop
  lib.rs               Library root: every module, for the program and the tests
  scheduler.rs         BPF skeleton lifecycle, tuning knobs I/O, ring and oscillator
                         reads
  adaptive.rs          Adaptive control loop (depth and refill rings, live load
                         graph, derived knobs, quiescence freeze)
  chaos.rs             Chaos primitives on raw windows, no EWMA: HVG mean degree,
                         Bandt-Pompe D=3 permutation entropy, RQA determinism,
                         Kim-Jo burstiness, Veitch-Abry Hurst, lag-1
                         autocorrelation
  tuning.rs            Knob types, the base profile the derivations move from,
                         the regime's slice, tau-scaled caps, the applied clamp,
                         quiescence + adaptive-rarity retune
  topology.rs          CPU topology detection, Laplacian pseudoinverse, effective
                         resistance, ranked peer lists, distance tables (sysfs -> BPF maps)
  watchdog.rs          Control-loop stall detector (10s heartbeat, abort on miss)
  bpf_intf.rs          Mirror of intf.h constants (MAX_CPUS, MAX_AFFINITY_CANDIDATES,
                         the placement cost's rail), read against the header by a test
  bpf_skel.rs          libbpf-cargo-generated BPF skeleton bindings
  log.rs               Logging macros
  bpf/
    main.bpf.c         BPF scheduler
    intf.h             Shared structs: tuning_knobs, the depth and refill rings
build.rs               vmlinux.h generation + BPF compilation
tests/
  suite.toml           The suite as PRISM runs it, the benches only where named
  adaptive.rs          The control loop's measures: Refill pairing, the crossing, the
                         applied equilibrium, ranked lag-1
  bpf_intf.rs          The mirrors read against intf.h, the knobs as BPF applies them
  chaos.rs             The raw window's order through wrap and span
  topology.rs          The affinity rank's rung order and the domain map
  gate.toml            The integration gate as a PRISM bench file, run on both arms
  gate.rs              Its four layers (dispatch, latency, responsiveness, contention)
  helicoprion.toml     Piotr Gorski's helicoprion as a PRISM bench file
  prism-helicoprion.py One session of it, run from its installed package
  prism_helicoprion_gate.py The session and the bench file, checked offline
  prism_route_gate.py  The commands pandemonium.py gives PRISM, checked offline
  manager_gate.py      Its build, labels, log and status, checked offline
  export_gate.py       The crate export_scx.py writes and its stops, checked offline
  source_gate.py       What may not stand in src/, read through montauk's static lane
  scx_export.py        That crate written into scx's main and built as scx's CI builds it
  wakes.rs             Whose wake it was and how long a task waited, as the loaded
                         scheduler wrote it down
  wakes.py             Builds it and has PRISM boot it in guests
  loader.py            Builds the program and has PRISM end it and hold its load in guests
  vm-matrix/tickets/   That test, the loader's three, scx's CI and sched-ext/scx#3966,
                         each as kernels by schedulers that PRISM boots in guests
include/
  scx/                 Vendored sched_ext headers
```

### Data Flow

```
BPF per-CPU rings                   Monitor Loop (1s)
(depth_ring, refill_ring)    --->   Drain every finished bucket
                                      |
                                      v
                                    domain windows + refill pairs
                                      -> quiescence freeze (occupancy)
                                      -> live load graph
                                      -> regime -> base profile
                                      -> derive each knob from its domain's
                                         series (lane depth -> slice,
                                         arrivals -> batch,
                                         persistence, tail, slowing -> rescue,
                                         queued wait -> standing hold)
                                      -> write what moved past its own spread;
                                         the rescue threshold holds while the
                                         oscillator corrects
                                      |
                                      v
                                    BPF reads knobs on next dispatch

Distance tables:  reff_value, reff_frac, domain_phi -> BPF steal, warm hold,
                  requeue preempt
Placement:        affinity_rank (rung, then R_eff) -> the seat ladder in
                  select_cpu and enqueue (BPF-internal, no Rust input)
Sojourn scan:     codel_thresh_ns knob -> BPF tick() own CPU + rotating scan
CoDel target:     codel_target_ns (BPF-internal, damped oscillation, no Rust input)
Queue clocks:     queue_clock per DSQ (BPF-internal, written at insert and departure)
```

One loop, zero mutexes. BPF produces the depth and refill rings, Rust reads them once per second. Rust writes knobs, BPF reads them on the next scheduling decision. The CoDel target and the queue clocks are fully BPF-internal.

### Tuning Knobs (BPF map)

| Knob | Default | Owner | Purpose |
|------|---------|-------|---------|
| `slice_ns` | 1ms | Derived (regime, lane depth) | Base slice, every task that is not standing |
| `batch_slice_ns` | 20ms | Derived (traffic shape) | Standing slice ceiling, the grant for a task that has already held a CPU for a full target on each of its last two runs |
| `standing_targets` | 4 | Derived (queued wait) | Live CoDel targets a standing task may hold the CPU for, the other bound on that grant |
| `codel_thresh_ns` | 5ms | Derived (persistence, tail, critical slowing) | Age at which `tick()` kicks a CPU holding an aged waiter |
| `waker_leave_ns` | 0 | Adaptive arm (25us) | A waker that blocks this soon after each of its wakes seats its partner as a sync waker does, where the partner runs next. 0 turns that seat off, as on the BPF arm, where a sync wake's bound is the constant `WAKER_LEAVE_NS` (25us) |
| `phi_base_ns` | 0 | Measured (the paired refill) | What a steal across an L3 pays on top of τ's base cost, 5-100us. 0, no reading, charges none |
| `topology_tau_ns` | 0 | Topology | Fiedler-derived time constant, capacity-aware in core count; every other bound scales from it |
| `codel_eq_ns` | 0 | Topology | Spectral CoDel equilibrium, a position inside the target band |

The distance scale is not a knob. Rust folds it into the distance tables at topology detect, so BPF reads a price by index instead of multiplying at dispatch. Topology-owned fields are written at detect and on hotplug, and the Adaptive loop preserves them on every write. The knob map is per-CPU, so `topology_tau_ns`, `codel_eq_ns` and `phi_base_ns` must hold the same value on every CPU, and the Rust writer broadcasts the three from slot 0.

## Requirements

- Linux kernel 6.12+ with `CONFIG_SCHED_CLASS_EXT=y`
- Rust toolchain
- clang (BPF compilation)
- system libbpf
- pkg-config (finds the system libbpf at build)
- bpftool (generates vmlinux.h from the running kernel's BTF at build)
- Root privileges (`CAP_SYS_ADMIN`)

```bash
# Arch Linux
pacman -S clang libbpf bpf rust pkgconf
```

## Build & Install

```bash
# Build manager (recommended)
./pandemonium.py rebuild        # Force clean rebuild
./pandemonium.py install        # Build + install to /usr/local/bin + systemd service file
./pandemonium.py status         # Show build/install status
./pandemonium.py clean          # Wipe build artifacts

# Manual
CARGO_TARGET_DIR=$HOME/.cache/pandemonium-build cargo build --release
```

vmlinux.h is generated from the running kernel's BTF via bpftool into the build's own output directory, and again whenever the kernel's BTF changes. The cargo target tree lives at `~/.cache/pandemonium-build`.

After install the service is neither enabled nor started:

```bash
sudo systemctl start pandemonium          # Start now
sudo systemctl enable pandemonium         # Start on boot
```

## Usage

```bash
sudo pandemonium                  # Default: The Adaptive Layer on
sudo pandemonium --no-adaptive    # BPF alone (no Rust control loop)
```

`./pandemonium.py install` puts the program at `/usr/local/bin/pandemonium`, and scx's package installs the same scheduler as `scx_pandemonium`. A cgroup's CPU limit (`cpu.max`), a container's among them, does nothing while PANDEMONIUM is loaded: It implements none of sched_ext's cgroup callbacks.

There is no compositor allowlist, no learned name database and no behavioural tier to earn — there is no task class at all. Every site that once asked what a task *is* now asks what it is *owed*, in nanoseconds, against the live CoDel target. Every session, from cold, with nothing remembered.

### Monitoring

The scheduler logs its start, the topology it detected, a hotplug, a warning and its shutdown, and nothing per second. It keeps no counters for display and serves no readings: A run is read from outside, off the montauk recordings PRISM's benches take by default (see Benchmarking).

## Benchmarking

PRISM runs every bench: The harness this tree is tested and benched with, installed at `/usr/local/bin/prism`. `./pandemonium.py prism NAME ARGS` is `prism bench NAME ARGS`, each word passed on as typed. Where ARGS name no field, it is EEVDF and both arms of the installed PANDEMONIUM, and the report carries the version, the commit and the changes that program says it was built from, which `prism compare` reads under `--by version`, `--by commit` and `--trajectory`. Nothing is built first: A build that is not installed is an `--arm` of its own.

```bash
./pandemonium.py prism profile                          # The report to share: Seven recorded draws under EEVDF and each arm, every name in it hashed
./pandemonium.py prism media --iterations 3             # Frame pacing under a synthetic game, and the audio cycles a silent PipeWire stream misses beside it
./pandemonium.py prism media --cells paced,sleep_spin   # The 144 Hz cells alone: Paced by a timer, and by the game's own limiter
./pandemonium.py prism fork_thread                      # Messaging storms, in threads and in processes, with the system-wide PMU's counters
./pandemonium.py prism migration                        # What a move between CPUs costs a task by the memory it holds, against what waiting costs it
./pandemonium.py prism scale                            # Width sweep: Latency, burst, longrun, mixed, deadline, IPC, launch
./pandemonium.py prism scale --cells ipc                # Its IPC cell alone: Round trips by primitive (pipe, socket, eventfd, sem, fanout)
./pandemonium.py prism power                            # Package energy: Idle floor, messaging's J per message, paced frames' J per frame
./pandemonium.py prism coldwake                         # How long a task woken on a cold core waits, two montauk captures of each arm
./pandemonium.py prism pcpu                             # Per-CPU queue correctness (4 tests), and the stream's missed cycles under the burst test's fork storm
./pandemonium.py prism contention                       # Contention stress (6 phases)
./pandemonium.py prism scx                              # Each arm loaded under stress-ng, held 45 s and stopped as sched-ext/scx's CI stops it
./pandemonium.py prism workload --cmd "CMD"             # A command of your own under each arm, its exit status and wall seconds the samples
./pandemonium.py prism sys --duration 600 --only pandemonium   # Ten minutes of the box as you use it, under the Adaptive arm
./pandemonium.py helicoprion --iterations 5             # Piotr Gorski's helicoprion
```

The flags are PRISM's own. `prism --help` lists them all, and these are the ones a run here takes most:

```bash
--iterations N        # Run every arm N times, with one report over all N
--schedulers LIST     # EEVDF and exactly these, each a program on PATH: pandemonium,scx_lavd
--only LIST           # Exactly these, EEVDF only if named
--arm NAME=COMMAND    # A scheduler by its command, under the label NAME: "bpf=pandemonium --no-adaptive", new=~/.cache/pandemonium-build/release/pandemonium
--rounds N            # An A/B between --arm builds: N rounds of one iteration, N a multiple of the arm count
--cells LIST          # These cells of the bench
--cores LIST          # The core widths of a bench that sweeps them
--no-trace            # Without the montauk recordings a bench takes by default
--plan                # What the command would run and how it reads, and nothing run
```

`--rounds N` is for an A/B between builds on a box that drifts, its field two or more `--arm`s and nothing else: `./pandemonium.py prism fork_thread --rounds 6 --arm old=PATH --arm new=PATH`. PRISM runs the bench N times at one iteration, every arm in each round and the arm order turned by one a round, then prints the pooled comparison of that pass's files and, beside it, the rounds each arm read above, below and level with another, each round read against itself. The pass's read lands in `~/.cache/prism/<run>-rounds/`, named on its `ROUNDS:` line, and `prism compare --rounds` reads that folder again.

Scale, pcpu, contention and scx sweep core counts via CPU hotplug (2, 4, 8, ..., max), and `--cores` narrows them; the other benches run at the box's own width. Every bench but scale, coldwake, sys and profile turns the arms' order by one an iteration. Fork-thread's two storms, 24 groups in threads and then in processes, read the system-wide PMU's cycles, instructions, cache misses, migrations and context switches over each run. Media's game is calibrated on EEVDF before the first arm and after the last, with a silent PipeWire stream playing through every run where the session has one. Migration's tasks hold 16 KiB, 256 KiB or 4 MiB, pinned nowhere: Each sleeps to a deadline, wakes and walks its memory once, beside tasks that leave gaps on every CPU, or none, and its reading is the time from the deadline to the end of the walk. Pcpu's four tests (burst, steal from 4 CPUs, sojourn and pcpu_starve) ask whether a task queued for one CPU can be left there, each failing an iteration past its bound, and the burst counts the stream's missed cycles as media does. Contention's six phases (regime_sweep, deficit_storm, sojourn_pressure, longrun_interactive, burst_recovery and mixed_storm) run in that order under one load of each arm, and an ejection ends that arm's pass at the phase it came in. Scx loads each arm under `stress-ng -t 31 --aggressive -M -c N -f N --affinity 1 --affinity-delay 1 --affinity-pin` as sched-ext's CI does, stops it with SIGTERM 45 seconds after it started and grades it on its own exit status, with any `BUG:`, `WARNING:`, error, stall or timeout line in its output flagged beside that grade, and EEVDF is no arm of it. Power's three cells, idle_floor (a 30-second sleep), messaging (perf bench sched messaging's storm of 24 groups in threads) and paced (media's 144 Hz game for 30 seconds, its work per frame calibrated on EEVDF), each rest 30 seconds under the loaded arm and are read off montauk's recording of the run: Its wall seconds and the package's energy, average watts and mean temperature, messaging's joules per message and paced's frames, joules per frame, late frames and 1% low. Coldwake's two captures are read for wake to run, cold wakes and kick latency.

Scale's compile cell runs only where a command is given. This tree is `--cmd "CARGO_TARGET_DIR=$HOME/.cache/pandemonium-build/scale cargo build --release" --clean-cmd "cargo clean --target-dir $HOME/.cache/pandemonium-build/scale"`, and `--settle 10` rests each arm 10 seconds after it loads, as in the scale tables above.

Each cell PRISM gives a recorded draw takes one montauk recording ahead of its timed runs: Every fork-thread and media cell, every migration cell but its price, pcpu's burst, contention's two traced cells (deficit_storm, sojourn_pressure) and scale's latency, longrun, mixed, ipc and launch. The load runs on every CPU but the last and montauk alone on that one, and scale's, pcpu's and contention's take theirs at widths of 3 CPUs or more. The recordings land in `/tmp/prism/<scheduler>/`, the reports and `.prom` files in `~/.cache/prism/`. A sched_ext scheduler that a systemd unit runs is stopped through that unit for the run and started again at its end. PRISM takes root itself where it needs it, so run it without `sudo`.

`prism bench profile` is the one command a user runs to send a report. Under EEVDF, the neutral reference, and under each of PANDEMONIUM's two arms, it takes seven montauk recordings at the box's width: The messaging storm in threads and in processes, the IPC pairs under full load, a storm of short tasks fired under full load, four batch tasks a CPU beside a latency probe, a core let go cold between bursts for 60 seconds and 30 seconds of the cpu_release storm, the last two under the powersave governor. Each recording is read for wake to run (its p99 and worst, and the shares that ran cross-domain or waited a tick), dispatch stalls, cold wakes, the storm's reenqueues and unanswered kicks, with the dispatch-stall, storm and kick-latency verdicts and montauk's digest of the recording. Every read passes montauk's `--redact`, so each process is named by montauk's hash of its name and a path under your home reads as `~`: The report is the one file you share, and the raw recordings stay local. montauk is the only data source; PRISM orchestrates and assembles, nothing more.

If montauk isn't installed, PRISM clones it from its repo and drives montauk's own installer: Two prompts up front decide whether it installs montauk permanently (capped so `--trace` needs no sudo) or builds it just for the run and removes it once the report is written, and a montauk behind its repo is offered an upgrade. PRISM ejects any scheduler it loaded if you Ctrl+C, and when a build dependency is missing it prints the exact install command for your distro (CachyOS, Arch, Gentoo, OpenSUSE, Ubuntu, NixOS). Share the resulting `~/.cache/prism/prism-profile-*.log`.

If you have already isolated the problem to one program, record that program directly, under the scheduler the box runs now and with nothing loaded or stopped: `prism arm --trace CMD` runs your command once in the folder you typed it in, as you and never as root, until it exits or for `--duration` seconds, and `prism arm --attach NAME --duration SECS` records an already-running program by name and leaves it running. The report gives the wake-to-run wait of the program's threads and montauk's ledger of how their time split between running, runnable and blocked, with a command's exit status and seconds beside them. Unlike `profile`'s report it is not redacted: It names your command, its threads and the programs that ran beside them, so read it before you share it.

`prism bench workload --cmd "CMD"` runs a command under each arm of the field at the box's width instead, each iteration a fresh load of every arm with their order turned by one. The command runs through `sh -c` as you, in this tree's folder and never as root, and what it leaves in its process group is stopped when it ends. Its exit status and wall seconds are the samples, with the runs that exited 0 counted beside them, so a test that passes under one build and fails under another is a number. `--duration` caps each run, stopping it with SIGTERM and SIGKILL 5 seconds on, and a capped run reads -15. Each arm runs the command once more under montauk ahead of its timed runs, and that run's own exit status and seconds print beside its wake-to-run wait and montauk's thread ledger of it; where the timed runs failed and that run did not, the report says its capture holds no failing run.

`prism bench sys --duration SECS` holds each arm for that long while you use the box, with no load of PRISM's own, and keeps the scheduler's output under `~/.cache/prism/pandemonium/`. `--cells probed` runs a latency probe beside the session.

`./pandemonium.py helicoprion` runs [helicoprion](https://github.com/Seafoam-Labs/helicoprion), Piotr Gorski's scheduler benchmark, and carries none of it. It is a PRISM bench file, `tests/helicoprion.toml`: PRISM loads each arm, the installed program runs one session under it as you, its thread pairs passing a token on an idle box and then beside a hog on every CPU, and each metric of its result file is a row of PRISM's report, with helicoprion's own direction where it scores one. It takes the same field and flags as any other bench, and a second of each workload is recorded under each arm unless `--no-trace` drops it. Where helicoprion is missing, or its package is behind the one the box can get, you are asked before anything installs: Through Shelly or pacman where a repository carries the package, otherwise by building Devario's own PKGBUILD with makepkg. `--cmd PATH` runs a helicoprion of your own as it stands.

## Testing

```bash
prism suite run                                                        # The unit tests, the Python gates and the guests (PRISM, no root)
CARGO_TARGET_DIR=$HOME/.cache/pandemonium-build cargo test --release   # The unit tests alone (no root)
python3 tests/wakes.py                                                 # The scheduler loaded in guests, on three kernels (PRISM, no root)
python3 tests/loader.py                                                # The program ended and its load held in guests, on four kernels (PRISM, no root)
python3 tests/source_gate.py                                           # What may not stand in src/ (montauk, no root)
prism suite run --only gate                                            # Integration gate, both arms of the installed build (PRISM, root)
prism suite run --only scx-export,scx-ci                               # scx's own CI on the exported crate, in guests (PRISM, no root)
```

14 unit tests in `tests/` drive the library from outside, and `src/` holds none. They are of the pure-Rust logic: The raw window's order through wrap and span, ranked lag-1, the refill pairing, the crossing's rail, the applied clamp, the mirrors of `intf.h`, the affinity rank's rung order, the domain map on parts of up to 384 CPUs, τ over the CPUs left online and a part of one CPU. The Python gates, `tests/*_gate.py`, check what `pandemonium.py` hands PRISM, both bench files, whose folder a build goes to, the sources `status` watches, how an export is labelled, helicoprion's session, the crate `export_scx.py` writes and what may not stand in `src/`, with no root, scheduler or workload.

The other tests load the scheduler, so they run in guests and never on the box: `tests/wakes.py` builds `tests/wakes.rs`, and PRISM boots it with 8 CPUs in two L3s, and with 12 for the last of them, on Linux 6.13, 6.18 and 7.3, which count the interrupts being served in three different places. In the first a task sleeps 200 times on a timer and 200 on a socket's timeout, each ending over a busy thread, and is then woken by another task through a pipe in its L3, a pipe across L3s and a loopback connection: The first two are credited to no one, the rest to their sender. In the second 24 threads wait one another out on one CPU beside two quick sleepers, and the Adaptive Layer reads the long wait that the average hides. In the third threads take turns on seven CPUs, a timer's wake cuts in on two of them every millisecond, and a task woken there that may not cut in still runs within the starvation bound. In the fourth a task that stops right after its wakes wakes a partner, beside threads that fill the seats and beside a lane past the starvation bound, and the partner runs at once and does not wait out the lane. In the fifth a cut takes a task off its CPU with work left, once where one task always wakes it and once where two do in turn, and it runs on at once where the seat is empty, behind others on the seat and behind a lane past the starvation bound. In the sixth 96 tasks that never sleep share two CPUs beside three sleepers and time their own turns, and no more than one turn in ten ends inside 50 us with a wait of 5 ms or more behind it. In the seventh 24 such tasks on each of two CPUs give their CPU up 900 us into a turn, so the next comes in just ahead of the tick, and no more than one turn in ten ends inside 400 us with such a wait behind it. In the eighth four are pinned to one CPU that a real-time thread takes for 20 us of every 250: The scheduler stays loaded and none of them waits past the starvation bound. In the ninth five tasks that never sleep are free on two CPUs for ten seconds: The one with the least CPU time has no less than seven tenths of the one with the most, and together they change CPU no more than five times for every four times a CPU may take a peer's requeue ahead of its own, once a tau. In the tenth a task that wakes one other and sleeps gives it its own CPU, and one that wakes two in turn and works on does not. In the eleventh a CPU that runs dry takes a waiting task from a peer in its L3 after the base cost, and from one across an L3 only after the crossing as well. In the twelfth, with 12 CPUs, a task that never sleeps is interrupted while one CPU of its L3 idles, one its idle search does not ask, and all of the other L3: At least nine times in ten it runs on beside its cache. Three more run with 8 CPUs. A task its own timer wakes, with a task that never sleeps on every CPU, takes its own CPU again. A task the kernel holds to its CPU while it reads a per-CPU map stays there beside idle CPUs, and the scheduler stays loaded. A task that changes its own policy every 150 us begins no new turn by it, and a task pinned beside it is not left to wait it out. Four more run with 12: In three, ten CPUs are taken off ahead of the load, leaving CPUs 0 and 1, 0 and 2 or 0 and 11, and five busy tasks share the two, τ is that of two CPUs, a task a timer wakes is not left waiting and the kernel counts no task sent to a CPU that is off. In the fourth the ten go off under a loaded scheduler and come back: No task goes a fifth of a second without running, and once the ten are off the kernel counts none sent to them.

`tests/loader.py` builds the program and PRISM boots it as a guest's scheduler on Linux 6.12, 6.13, 6.18 and 7.3, in three tickets. The kernel ends the scheduler on a stalled task and the program must exit 1, so a service that restarts on failure loads it again. SysRq-S ends it and it must exit 0. Its load is held 15 seconds, past the watchdog's 10, and it must attach.

The integration gate is a PRISM bench file, `tests/gate.toml`. PRISM loads each arm of the installed build, runs the four layers of `tests/gate.rs` under it as you, stops it and writes its report to `~/.cache/prism/`. Dispatch runs compiles through the scheduler one after another and holds a floor on how many finish; latency, responsiveness and contention time how late sleeping tasks wake, on an idle box and beside a busy thread a CPU, and each fails past its own limit. An arm that does not load, leaves early or does not exit cleanly fails too. The layers are `#[ignore]`, so a plain `cargo test` leaves them out, and run outside PRISM they fail unless PANDEMONIUM is loaded.

Ahead of an export, two steps of the suite stand in for scx's CI. `scx-export` writes the crate into a checkout of scx's main under `/tmp` and builds it there with their `ci` profile, the BPF by the clang 22 their workflow names. `scx-ci` is a PRISM ticket, `tests/vm-matrix/tickets/scx-ci.toml`: It verifies that crate on the six kernels their two veristat jobs name, bare and under each preset in `veristat/`, then runs their `ci` build under load on each. The ticket is held to the kernels scx's workflow names when it runs, and is refused where the two have parted.

## sched-ext/scx Integration

PANDEMONIUM is included in the sched-ext/scx monorepo. `export_scx.py` automates the import:

```bash
./export_scx.py /path/to/scx
```

Copies source into `scheds/rust/scx_pandemonium/`, renames the crate, replaces `build.rs` with `scx_cargo::BpfBuilder`, swaps `libbpf-cargo` for `scx_cargo`, registers the workspace member and runs `cargo fmt`. `tests/` stays in this tree, and an export that cannot make one of its patches stops there. Before it copies anything it asks `tests/source_gate.py` what `src/` holds, and stops on a fault.

scxcli and scxtui start schedulers from scx's scheduler catalog (`services/catalog.json`, version 2), and scx_pandemonium is listed there: `scxcli start scx_pandemonium` runs the Adaptive arm. The BPF arm needs an option, and a profile with options comes only from an administrator's `/etc/scx/catalog.json`, never the shipped catalog. Its profile is in `catalog/profiles.json`, which ships in the scx crate too. To add it:

```bash
scxcli catalog show > catalog.json
# append the entry from catalog/profiles.json to "recommended"
sudo scxcli catalog save < catalog.json
scxcli start pandemonium-bpf      # scx_pandemonium --no-adaptive
sudo scxcli catalog reset         # back to scx's shipped catalog
```

The override replaces the shipped catalog whole and stops following scx's updates to it until it is reset. `./pandemonium.py install` offers to add the profile when scxcli and scx's scx_pandemonium are both installed, and `export_scx.py` ships it with the crate and stops if scx's catalog no longer lists scx_pandemonium as featured or stable.

## Attribution

- `include/scx/*` headers from the [sched_ext](https://github.com/sched-ext/scx) project (GPL-2.0)
- vmlinux.h generated from the running kernel's BTF
- Included in the [sched-ext/scx](https://github.com/sched-ext/scx) project

## References

[1] D.J. Klein, M. Randic. "Resistance Distance." *Journal of Mathematical Chemistry* 12, 81-95, 1993. [doi:10.1007/BF01164627](https://link.springer.com/article/10.1007/BF01164627)

[2] A.K. Chandra, P. Raghavan, W.L. Ruzzo, R. Smolensky, P. Tiwari. "The Electrical Resistance of a Graph Captures its Commute and Cover Times." *STOC 1989*, 574-586. Journal version: *Computational Complexity* 6(4), 312-340, 1996. [doi:10.1007/BF01270385](https://link.springer.com/article/10.1007/BF01270385)

[3] P. Christiano, J.A. Kelner, A. Madry, D.A. Spielman, S.-H. Teng. "Electrical Flows, Laplacian Systems, and Faster Approximation of Maximum Flow in Undirected Graphs." *STOC 2011*, 273-282. [arXiv:1010.2921](https://arxiv.org/abs/1010.2921)

[4] L. Chen, R. Kyng, Y.P. Liu, R. Peng, M.P. Gutenberg, S. Sachdeva. "Maximum Flow and Minimum-Cost Flow in Almost-Linear Time." *FOCS 2022*. Journal version: *Journal of the ACM* 72(3), 2025. [arXiv:2203.00671](https://arxiv.org/abs/2203.00671)

[5] K. Nichols, V. Jacobson. "Controlling Queue Delay." *ACM Queue* 10(5), 20-34, 2012. [doi:10.1145/2208917.2209336](https://doi.org/10.1145/2208917.2209336)

[6] K. Nichols, V. Jacobson. "Controlled Delay Active Queue Management." *RFC 8289*, January 2018. [rfc-editor.org/rfc/rfc8289](https://www.rfc-editor.org/rfc/rfc8289.html)

[7] M. Fiedler. "Algebraic Connectivity of Graphs." *Czechoslovak Mathematical Journal* 23(2), 298-305, 1973. [doi:10.21136/CMJ.1973.101168](https://dml.cz/dmlcz/101168)

[8] R.D. Blumofe, C.E. Leiserson. "Scheduling Multithreaded Computations by Work Stealing." *Journal of the ACM* 46(5), 720-748, 1999. [doi:10.1145/324133.324234](https://dl.acm.org/doi/10.1145/324133.324234)

[9] C. Bandt, B. Pompe. "Permutation Entropy: A Natural Complexity Measure for Time Series." *Physical Review Letters* 88(17), 174102, 2002. [doi:10.1103/PhysRevLett.88.174102](https://doi.org/10.1103/PhysRevLett.88.174102)

[10] B. Luque, L. Lacasa, F. Ballesteros, J. Luque. "Horizontal Visibility Graphs: Exact Results for Random Time Series." *Physical Review E* 80(4), 046103, 2009. [doi:10.1103/PhysRevE.80.046103](https://doi.org/10.1103/PhysRevE.80.046103)

[11] N. Marwan, M.C. Romano, M. Thiel, J. Kurths. "Recurrence Plots for the Analysis of Complex Systems." *Physics Reports* 438(5-6), 237-329, 2007. [doi:10.1016/j.physrep.2006.11.001](https://doi.org/10.1016/j.physrep.2006.11.001)

[12] S. Butterworth. "On the Theory of Filter Amplifiers." *Experimental Wireless and the Wireless Engineer* 7, 536-541, October 1930. [worldradiohistory.com, the issue's scan](https://worldradiohistory.com/UK/Experimental-Wireless/30s/Wireless-Engineer-1930-10.pdf)

[13] K.-I. Goh, A.-L. Barabási. "Burstiness and Memory in Complex Systems." *EPL (Europhysics Letters)* 81(4), 48002, 2008. [doi:10.1209/0295-5075/81/48002](https://doi.org/10.1209/0295-5075/81/48002)

[14] E.-K. Kim, H.-H. Jo. "Measuring Burstiness for Finite Event Sequences." *Physical Review E* 94(3), 032311, 2016. [doi:10.1103/PhysRevE.94.032311](https://doi.org/10.1103/PhysRevE.94.032311)

[15] D. Veitch, P. Abry. "A Wavelet-Based Joint Estimator of the Parameters of Long-Range Dependence." *IEEE Transactions on Information Theory* 45(3), 878-897, 1999. [doi:10.1109/18.761330](https://doi.org/10.1109/18.761330)

[16] M. Scheffer, J. Bascompte, W.A. Brock, V. Brovkin, S.R. Carpenter, V. Dakos, H. Held, E.H. van Nes, M. Rietkerk, G. Sugihara. "Early-Warning Signals for Critical Transitions." *Nature* 461(7260), 53-59, 2009. [doi:10.1038/nature08227](https://doi.org/10.1038/nature08227)

[17] C. Boettiger, A. Hastings. "Quantifying Limits to Detection of Early Warning for Critical Transitions." *Journal of the Royal Society Interface* 9(75), 2527-2539, 2012. [doi:10.1098/rsif.2012.0125](https://doi.org/10.1098/rsif.2012.0125)

[18] L.M. Pecora, T.L. Carroll, J.F. Heagy. "Statistics for Mathematical Properties of Maps Between Time Series Embeddings." *Physical Review E* 52(4), 3420-3439, 1995. [doi:10.1103/PhysRevE.52.3420](https://doi.org/10.1103/PhysRevE.52.3420)

[19] J. Cheeger. "A Lower Bound for the Smallest Eigenvalue of the Laplacian." In R.C. Gunning (ed.), *Problems in Analysis: A Symposium in Honor of Salomon Bochner*, Princeton University Press, 195-199, 1970. [doi:10.1515/9781400869312-013](https://doi.org/10.1515/9781400869312-013)

[20] M. Fiedler. "A Property of Eigenvectors of Nonnegative Symmetric Matrices and Its Application to Graph Theory." *Czechoslovak Mathematical Journal* 25(4), 619-633, 1975. [doi:10.21136/CMJ.1975.101357](https://dml.cz/dmlcz/101357)

[21] W. Barrett, E.J. Evans, A.E. Francis, M. Kempton, J. Sinkovic. "Spanning 2-Forests and Resistance Distance in 2-Connected Graphs." *Discrete Applied Mathematics* 284, 341-352, 2020. [doi:10.1016/j.dam.2020.03.061](https://doi.org/10.1016/j.dam.2020.03.061), [arXiv:1901.00053](https://arxiv.org/abs/1901.00053)

[22] E.H. Bareiss. "Sylvester's Identity and Multistep Integer-Preserving Gaussian Elimination." *Mathematics of Computation* 22(103), 565-578, 1968. [doi:10.1090/S0025-5718-1968-0226829-0](https://doi.org/10.1090/S0025-5718-1968-0226829-0)

## License

GPL-2.0-only. Copyright (c) 2026 Will Clingan.
