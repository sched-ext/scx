// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Will Clingan
// scx_panda -- A SCHED_EXT SCHEDULER BUILT FROM DISCARDED IDEAS AND UNSPENT
// POTENTIAL
//
// EVERYTHING THAT DECIDES LIVES HERE. THE RUST SIDE LOADS THE PROGRAM, SIZES
// AND FILLS THE TOPOLOGY TABLES, AND READS COUNTERS.
//
// ARCHITECTURE:
//   SELECT_CPU IDLE FAST PATH -> PER-CPU DSQ (ADMISSION-BOUNDED, STEALABLE)
//   ENQUEUE TIER 1 IDLE FOUND -> THAT IDLE CPU'S PER-CPU DSQ (WARM)
//   ENQUEUE TIER 2 WARM-ANCHOR -> last_cpu PER-CPU DSQ
//   ENQUEUE TIER 3 FALLBACK    -> A REQUEUE ON ITS OWN CPU'S LANE
//   DISPATCH -> SWEEP, AGED LANE, OWN SEAT, SEAT STEAL, OWN LANE, LANE STEAL,
//               KEEP
//   TICK     -> PER-CPU SOJOURN (LOCAL + ROTATING SCAN) + PREEMPTION
//   STOPPING -> THE RUN HABIT: ONE EWMA OF SERVICE PER RUN, READ AS A PRICE
//
// EVERY MOVE IS PRICED, NEVER GATED. A PRICE COMPARES ONE MEASURED QUANTITY
// AGAINST ONE THRESHOLD IN NANOSECONDS; DISTANCE ENTERS AS WHAT A MOVE OF ITS
// CLASS IS MEASURED TO COST ON THIS BOX, AND WAKING AN IDLE CPU AS WHAT THAT
// CPU IS MEASURED TO TAKE. SEE THE MOVE'S PRICE.

#include <scx/common.bpf.h>
#include <scx/compat.bpf.h>
#include "intf.h"

char _license[] SEC("license") = "GPL";

// scx_bpf_task_set_slice() / scx_bpf_task_set_dsq_vtime() REPLACE DIRECT WRITES
// TO p->scx.slice / p->scx.dsq_vtime ON KERNEL 7.1+. THE WRAPPERS LIVE IN
// scx/compat.bpf.h AND PICK KFUNC-OR-DIRECT-WRITE VIA bpf_ksym_exists.
// READS OF THE SAME FIELDS ARE NOT DEPRECATED.

// CONFIGURATION (SET BY RUST VIA RODATA BEFORE LOAD)

const volatile u64 nr_cpu_ids = 1;

// BEHAVIORAL CONSTANTS

// PAIR LEDGER DEPTH. same_waker_runs COUNTS CONSECUTIVE WAKES FROM ONE PID.
// MIN IS HOW MANY LOOKS is_handoff_partner OWES BEFORE IT BELIEVES THE COUNT;
// CAP BOUNDS THE CREDIT A LONG-LIVED PAIR BANKS.
#define PAIR_OBS_MIN 8u
#define PAIR_OBS_CAP 16u

// THE WAKES A TASK ISSUES IN A RUN. THEIR AVERAGE IS KEPT IN SIXTEENTHS OF A
// WAKE, AND THE COUNT SATURATES WHERE ITS SIXTEENTHS STILL FIT A u32 WITH ROOM.
#define RUN_WAKES_FRAC 4
#define RUN_WAKES_CAP  4095u

// A BURST IS TWO WAKES OR MORE A RUN ON AVERAGE. A PAIR'S MEMBER WAKES ITS
// PARTNER ONCE A RUN, SO AN AVERAGE JUST PAST ONE IS A PAIR'S, NOT A BURST'S.
#define BURST_MIN_WAKES 2u


#define WEIGHT_INTERACTIVE   192   // 1.5X
#define WEIGHT_BATCH         128   // 1X

// STARVATION BOUND: THE AGE AT WHICH sweep_bound_preempt FORCES A HEAD OFF ITS
// CPU, AND THE TIME AWAKE PAST WHICH A RESIDENT READS AS ONE THAT DOES NOT
// SLEEP (seat_spent). TAU-DERIVED IN apply_tau_scaling() VIA K_LAG_CAP, CLAMPED
// [8MS, 80MS]; 13.3MS AT THE 12C REFERENCE. NOT AN ORDERING BOUND --
// task_deadline() RETURNS THE ARRIVAL STAMP AND READS NOTHING ELSE. THE VALUE
// BELOW IS A FALLBACK HELD ONLY UNTIL init() OR THE FIRST TICK AFTER THE
// LOADER WRITES THE TOPOLOGY DERIVES THE REAL ONE.
static u64 lag_cap_ns = 40000000ULL;

// THE SWEEP'S AND THE TICK SCAN'S WINDOWS. EACH ROTATES ONE SEAT A CLOCK STEP
// (2^20 ns, 1.05 ms) OVER ITS BUDGET OF SEATS, AND STARTED FROM THE CLOCK ALONE
// EVERY CPU HOLDS THE SAME WINDOW: A SEAT IS OUT OF IT FOR
// (nr_cpu_ids - BUDGET) STEPS A ROTATION, 4.2 ms OF THE SWEEP'S AT 12 CPUs AND
// 126 ms AT 128, PAST lag_cap_ns's OWN CEILING ON THE SWEEP THAT ENFORCES IT.
// SO THE CPUs SPLIT, BY THEIR NUMBER, INTO AS MANY WINDOWS SPACED EVENLY ROUND
// THE MACHINE AS KEEP A SEAT OUT OF ALL OF THEM NO LONGER THAN lag_cap_ns: ONE
// AT 12 CPUs, WHERE THE CLOCK'S OWN ROTATION ALREADY DOES, THREE AT 32 AND
// NINE AT 128. ANY CPU OF A WINDOW SWEEPS IT.
// A WINDOW A CPU, EVERY SEAT IN EIGHT WINDOWS AT ONCE, WAS MEASURED AT 12 CPUs:
// 22 PERCENT MORE RESCUES AND DISPATCHES UNDER A STANDING BACKLOG AND 1 TO 2
// PERCENT OF fork-thread's WALL, FOR 22 us OF contended's JOB WAKE p99.
// SET IN apply_tau_scaling(). A STRIDE OF 0 IS THE ONE WINDOW.
#define BOUND_SWEEP_BUDGET 8
#define TICK_SCAN_BUDGET   4
static u32 sweep_win_count = 1;
static u32 sweep_win_stride;
static u32 scan_win_count = 1;
static u32 scan_win_stride;

#define SLICE_MIN_NS 100000     // 100US FLOOR
// HOW MANY LIVE CoDel TARGETS A STANDING TASK MAY HOLD A CPU FOR. THIS IS THE
// BOUND A WAITER PAYS WHEN IT LANDS ON A BUSY CPU.
#define SLICE_STANDING_TARGETS  4ULL

// FIEDLER-SCALED TIMING CONSTANTS, Q16 DIMENSIONLESS RATIOS.
// target_ns = K_i * tau / 65536. EACH K_i IS A DIMENSIONLESS RATIO TO tau AND
// APPLIES TO EVERY TOPOLOGY UNCHANGED -- ONLY tau VARIES, 13.3MS AT THE 12C
// REFERENCE. K_LAG_CAP = 1.0 IS ONE COMMUTE TIME OF THE TOPOLOGY GRAPH.
#define K_Q16_SHIFT             16
#define K_CODEL_FLOOR             1147u   // 0.0175
#define K_CODEL_MAX               3277u   // 0.05
#define K_LAG_CAP                65536u   // 1.0

// OSCILLATOR DYNAMICS DERIVED FROM tau SO THE CONTROLLER RUNS ON THE SAME
// TIME CONSTANT AS THE CoDel TARGET RANGE IT MODULATES. pull_scale AND
// damping_shift ARE SMALL INTEGERS (1-4 AND 1-5 RESPECTIVELY) SO THEY USE
// DIRECT-DIVIDE RATHER THAN Q16 (Q16 LOSES PRECISION FOR SMALL-INTEGER
// OUTPUTS). velocity_cap COUPLES TO pull_scale: vcap = 50000 * pull.
#define K_OSC_PULL_THRESH_NS    10000000u  // 10MS PER pull-scale STEP
#define K_OSC_DAMP_THRESH_NS     8000000u  //  8MS PER damping-shift STEP
#define OSC_VELOCITY_CAP_PER_PULL  50000u  // vcap = OSC_VELOCITY_CAP_PER_PULL * pull


// GLOBALS

static u32 nr_nodes;

// A TASK WITH NO CONTEXT WAS PUT ON A QUEUE. ITS ARRIVAL CANNOT BE PAIRED WITH A
// DEPARTURE, SO NO CLOCK COUNTS IT, AND FROM THEN ON dispatch() ASKS ITS OWN
// SEAT AND LANE FOR A TASK WHATEVER THEIR CLOCKS READ. SET ONCE AND NEVER
// CLEARED: A TASK WHOSE CONTEXT COULD NOT BE ALLOCATED HAS NONE FOR ITS LIFE.
static bool untracked_queued;

// WHAT THE LOADER WRITES AFTER LOAD, AT TOPOLOGY DETECT AND ON HOTPLUG. ONE
// STRUCT WITH A NON-ZERO INITIALISER SO IT LANDS IN .data, WHICH THE POST-LOAD
// WRITER REACHES; A ZERO INITIALISER WOULD PLACE IT IN .bss.
//   generation            ADVANCED BY THE LOADER AFTER EVERY OTHER FIELD AND
//                         EVERY TABLE OF ONE TOPOLOGY IS WRITTEN. 0 = UNWRITTEN,
//                         THE INIT FALLBACK CONSTANTS STAND. apply_tau_scaling()
//                         RE-DERIVES ON A NEW ONE
//   tau_ns                THE TOPOLOGY TIME CONSTANT
//   codel_eq_ns           THE OSCILLATOR'S EQUILIBRIUM, A POSITION IN THE BAND.
//                         ITS INITIALISER IS codel_seed_ns's FALLBACK, AND
//                         NOTHING IS DERIVED FROM IT BEFORE A GENERATION ARRIVES
struct panda_topo {
	u64 generation;
	u64 tau_ns;
	u64 codel_eq_ns;
};
volatile struct panda_topo topo = {
	.codel_eq_ns = 2000000ULL,
};

// THE BASE KNOB SET, DERIVED FROM tau IN apply_tau_scaling(). THE INIT VALUES
// STAND ONLY UNTIL tau ARRIVES. NO USERSPACE WRITER. NOT static: LLVM SPLITS
// AN INTERNAL AGGREGATE INTO SCALARS WHILE BTF KEEPS THE STRUCT, AND THE
// KERNEL REFUSES THE .data DATASEC ON THE SIZE MISMATCH.
struct tuning_knobs knobs_g = {
	.slice_ns = 1000000,
	.batch_slice_ns = 20000000,
	.codel_thresh_ns = 5000000,
};
#define K_SLICE_CAP_Q16     9830u   // 0.15
#define K_BATCH_CAP_Q16    98304u   // 1.5
#define K_SOJOURN_Q16       9830u   // 0.15
#define SLICE_BASE_NS    1000000ULL
#define BATCH_BASE_NS   20000000ULL

// THE RUN HABIT. avg_run_ns IS AN EWMA OF THE SERVICE A TASK TAKES PER RUN,
// FED IN stopping() FROM sum_exec_runtime, alpha 1/8, SEEDED ON THE FIRST
// SAMPLE, THE SAMPLE CLAMPED TO EWMA_SAMPLE_CAP_TARGETS LIVE TARGETS. IT IS
// READ AS A PRICE AND NEVER AS A CLASS: seat_wait() TAKES THE RESIDENT'S HABIT
// AS THE BOUND ON WHAT IT HAS LEFT WHILE IT RUNS INSIDE IT.
#define EWMA_SHIFT 3
#define EWMA_SAMPLE_CAP_TARGETS 4
#define EWMA_HIST_BUCKETS 16

// NO GLOBAL PREEMPT FLAG: tick() DERIVES THE DECISION PER-CPU FROM ITS OWN
// QUEUE'S WAIT (pcpu_qclock) AGAINST ITS BAND, AND THE SEAT'S JUDGE PACES IT.
// PER-CPU SO NO TOKEN FOR CPUs TO RACE OVER.

// THE QUEUE CLOCK. ONE CACHE LINE PER QUEUE, WRITTEN AS TASKS ARRIVE AND LEAVE
// AND READ BY EVERY QUESTION ABOUT HOW LONG WORK HAS WAITED THERE. CoDel
// MEASURES SOJOURN AS AN ITEM LEAVES, AND THIS IS WHERE IT IS TAKEN.
//   arrivals, departures  EQUAL COUNTS ARE AN EMPTY QUEUE; NO DRAIN ERASES A COUNT
//   progress_ns           THE LAST DEPARTURE, OR THE ARRIVAL THAT MADE AN EMPTY
//                         QUEUE NON-EMPTY
//   last_sojourn_ns       THE WAIT OF THE LATEST TASK TO LEAVE TO RUN
//   next_act              THE EARLIEST THE JUDGE MAY ACT ON THIS QUEUE AGAIN
//   acts                  ACTS SINCE THE WAIT ROSE PAST ITS BOUND (CoDel's count)
//   resumed_n, resumed_since  A LANE'S ONLY: THE TASKS RESUMED AT ITS HEAD
//                         (enqueue's LAST TIER) AND WHEN THE OLDEST OF THEM
//                         BEGAN TO WAIT. THEY STAND AHEAD OF THE QUEUE AND ARE
//                         IN NONE OF THE COUNTS ABOVE: THE CLOCK KEEPS READING
//                         THE LANE'S OWN WORK
//   cut_ns                A SEAT'S ONLY: WHEN THE LATEST CUT ONTO IT WAS MADE,
//                         WRITTEN BESIDE cut_pid. enqueue's LAST TIER READS IT
//   cut_pid               A SEAT'S ONLY: THE PID THE LATEST CUT ONTO IT WAS FOR,
//                         WRITTEN BY THE CUT, WHICH TAKES NO ARRIVAL ON THE
//                         CLOCK (seat_task). SEE CUT_SELF_KICK_NS
struct queue_clock {
	u64 arrivals;
	u64 departures;
	u64 progress_ns;
	u64 last_sojourn_ns;
	u64 next_act;
	u64 acts;
	s32 cut_pid;
	u32 resumed_n;
	union {
		u64 resumed_since;
		u64 cut_ns;
	};
} __attribute__((aligned(64)));

// floor(sqrt(n)) FOR n IN [0, QCLOCK_ACTS_CAP]. THE CONTROL LAW'S DIVISOR, AS A
// TABLE BECAUSE BPF HAS NO FLOATING POINT.
#define QCLOCK_ACTS_CAP 64
static const u8 qclock_isqrt[QCLOCK_ACTS_CAP + 1] = {
	0, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8
};
static struct queue_clock pcpu_qclock[MAX_CPUS];
// THE LANE: EACH CPU'S SECOND QUEUE, FOR ITS OWN PLAIN REQUEUES. THE SEAT
// (pcpu_qclock, DSQ cpu) TAKES WAKES AND PARTNERS; THE LANE (lane_qclock, DSQ
// nr_cpu_ids + cpu) TAKES WHAT WAS PASSED OVER OR CUT. A WAKE NEVER SORTS
// BEHIND AN OLDER REQUEUE, AND THE SEAT'S CLOCK READS ONLY WHAT WAITS TO START:
// THE CLASS SPLIT THE DOMAIN QUEUE MADE BY ROUTING, KEPT ON EACH CPU. WITHOUT
// IT A HOG'S REQUEUE SORTED AHEAD OF EVERY LATER WAKE ON ITS CPU AND ipc's PIPE
// p99 READ 3,003 us AGAINST 15.
static struct queue_clock lane_qclock[MAX_CPUS];

// EVERY PER-CPU ARRAY INDEX GOES THROUGH cpu_slot(). THE
// INPUT PASSES A COMPILER BARRIER BEFORE THE MASK, SO CLANG KNOWS NOTHING OF
// ITS RANGE AND MUST EMIT THE AND ON THE REGISTER THAT INDEXES. WITHOUT IT
// CLANG PROVES THE MASK REDUNDANT FROM AN EARLIER COMPARE AND DELETES IT, THE
// COMPARE AND THE INDEX REACH THE VERIFIER ON DIFFERENT SPILLED COPIES, AND
// THE STORE IS REJECTED AS AN UNBOUNDED ACCESS. THE BARRIER AFTER THE MASK
// PINS NOTHING: THE AND IS GONE BY THEN.
static __always_inline u32 cpu_slot(u32 cpu)
{
	asm volatile("" : "+r"(cpu));
	return cpu & (MAX_CPUS - 1);
}

// THE KERNEL'S ONLINE MASK, MIRRORED: FILLED IN init() AND KEPT BY cpu_online()
// AND cpu_offline(). nr_cpu_ids COUNTS POSSIBLE CPUs, SO A RANGE TEST PASSES A
// CPU THAT IS OFFLINE, AND A TASK'S MASK KEEPS ITS OFFLINE CPUs TOO. AN OFFLINE
// CPU DISPATCHES NOTHING: A TASK ON ITS SEAT WAITS FOR ANOTHER CPU TO TAKE IT,
// AND AN INSERT ON ITS LOCAL DSQ IS BOUNCED BY THE KERNEL
// (SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE). ONE BYTE A CPU, WRITTEN ONLY ON HOTPLUG,
// WHERE THE KERNEL'S MASK COSTS A KFUNC PAIR A TEST.
static bool cpu_up[MAX_CPUS];

// A CPU A TASK MAY BE SEATED ON: INSIDE nr_cpu_ids AND ONLINE. EVERY SITE THAT
// NAMES A SEAT FROM MEMORY (home_cpu, last_cpu, prev_cpu, A RANK ROW THE LOADER
// HAS NOT YET REWRITTEN AFTER A HOTPLUG) ASKS THIS FIRST.
static __always_inline bool seat_ok(s32 cpu)
{
	return (u32)cpu < nr_cpu_ids && cpu_up[cpu_slot((u32)cpu)];
}

// REENQUEUE RATE-LIMIT. cpu_release CALLS scx_bpf_reenqueue_local() ON AN RT
// PREEMPTION THAT LEAVES A TASK BEHIND THE ONE IT PREEMPTED. A PER-CPU LEAKY
// TIME-BUDGET CAPS THE RATE: CREDIT ACCRUES WITH
// ELAPSED TIME AND IS SPENT PER REENQUEUE, SO SPARSE PREEMPTION REENQUEUES
// FREELY AND ONLY A SUSTAINED FLOOD THROTTLES. A BRIEF PREEMPTION LEAVES LOCAL
// TASKS HOME; THE REMOTE SOJOURN SCAN AND STEAL RESCUE A GENUINELY LONG HOLD.
// A PRICE ON THE ACT, NOT A GATE -- PLACEMENT IS UNTOUCHED.
#define REENQ_MIN_INTERVAL_NS  1000000ULL  // >= 1ms between reenqueues / CPU
#define REENQ_BURST_NS         2000000ULL  // SHORT BURST BEFORE THROTTLING
static u64 reenq_credit[MAX_CPUS];
static u64 reenq_last[MAX_CPUS];

// PAIR-WARM SEAT MARKER -- THE STEAL-SIDE HALF OF TIGHT-PAIR COLOCATION.
// THE SEAT SITES STAMP THE PARTNER'S PER-CPU SEAT HERE; STEP 1'S STEAL READS IT
// IN ONE INDEXED LOOKUP, NO REMOTE task_ctx DEREF, AND PRICES THE SPLIT AT THE
// IDLE WAKE IT COSTS THE PAIR. A PRICE, NOT A GATE -- A STARVING TASK IS STILL
// STOLEN AT A LONGER SOJOURN.
static u64 pair_warm_ns[MAX_CPUS];

// WHEN EACH CPU's RESIDENT LAST BEGAN TO RUN, STAMPED IN running() ON THAT CPU.
// A REMOTE READER GETS THE RESIDENT's SERVICE IN THIS RUN EXACTLY, WHERE ITS
// scx.slice MOVES ONLY AT THAT CPU's TICK OR NEXT SCHEDULING EVENT.
static u64 run_start_ns[MAX_CPUS];
// THE RESIDENT's RUN HABIT, avg_run_ns, STAMPED BESIDE IT. A REMOTE READER
// PRICES THE SEAT OFF THESE TWO AND NEVER DEREFERENCES THE RESIDENT's task_ctx.
static u64 run_expect_ns[MAX_CPUS];
// THE RUN WHOSE SEAT WAS LAST HANDED TO A SYNC WAKEE, BY ITS run_start_ns: A
// WAKER HANDS ITS SEAT TO ONE WAKEE A RUN. WRITTEN AND READ ONLY BY select_cpu
// ON THAT CPU, WHERE THE WAKER RUNS.
static u64 handed_run_ns[MAX_CPUS];
// WHEN THE RESIDENT LAST WOKE, STAMPED BESIDE THEM: A RESIDENT THAT HAS NOT
// SLEPT FOR THE STARVATION BOUND IS ONE A FAN-OUT WAKE MAY TAKE FROM.
static u64 run_awake_ns[MAX_CPUS];
// WHEN A RESIDENT THAT HAD NOT SLEPT FOR THE STARVATION BOUND LAST BEGAN A RUN
// ON EACH CPU. SUCH A TASK TAKEN FROM WAITS ON ITS LANE AND IS BACK INSIDE A
// MILLISECOND, SO A STAMP YOUNGER THAN THE BOUND SAYS THE DOMAIN HOLDS ONE
// WHETHER OR NOT IT IS ON A CPU THIS INSTANT.
static u64 unslept_ran_ns[MAX_CPUS];

// A BURST'S PLAN, ONE A CPU (burst_take). A TASK THAT WAKES SEVERAL IN A RUN
// FILLS ITS CPU's PLAN AT THE RUN'S FIRST FAN-OUT WAKE AND AGAIN EACH TIME THE
// PLAN IS SPENT, AND ITS WAKES OF THE RUN TAKE THE PLAN IN ORDER. select_cpu
// RUNS ON THE WAKER'S CPU, SO ONLY THAT CPU READS OR WRITES ITS PLAN. run IS
// THE WAKER'S run_start_ns: A PLAN FILLED IN ANOTHER RUN IS NEVER TAKEN.
// preempt MARKS A CPU WHOSE RESIDENT IS TAKEN FROM, WHERE THE OTHERS ARE
// CLAIMED IDLE.
#define BURST_PLAN_MAX 32
struct burst_plan {
	u64 run;
	u64 filled;
	u32 len;
	u32 next;
	s16 cpu[BURST_PLAN_MAX];
	u8  preempt[BURST_PLAN_MAX];
};
static struct burst_plan burst_plan[MAX_CPUS];

// THE SECOND LOOK. THE STEAL'S AGE BOUND SAYS HOW LONG A HEAD WAITS BEFORE IT
// MAY MOVE, AND A CPU ABOUT TO IDLE READ IT ONCE, AT THE INSTANT IT FREED: A
// HEAD A MICROSECOND OLD THERE WAS LEFT, THE CPU SLEPT, AND THE HEAD WAITED
// FOR ITS RESIDENT OR FOR THE NEXT CPU TO FREE (frame heavy, TRACED: 32 us
// MORE AT THE MEDIAN, STOLEN ANYWAY SEVEN TIMES IN TEN). A CPU THAT LEAVES A
// SEAT'S HEAD UNDER ITS AGE BOUND NOW LOOKS AGAIN UNTIL THE HEAD IS OLD ENOUGH
// TO TAKE OR GONE.
//   left_at  THE dispatch() WHOSE WALK LEFT SUCH A HEAD, BY ITS CLOCK READING
//   until    WHEN THE LAST HEAD THE FREEING LOOK LEFT COMES OF AGE
//   first    THE WALK NOW RUNNING IS THE FREEING LOOK'S
// ONLY THE LOOK OF A CPU A TASK JUST LEFT OPENS THE WINDOW AND NO LATER LOOK
// EXTENDS IT, SO A CPU BESIDE A SEAT THAT KEEPS FLOWING YOUNG HEADS SLEEPS WHEN
// THE WINDOW ENDS. A HEAD IS WAITED FOR ONLY WHEN IT COMES OF AGE SOONER THAN
// WAKING THIS CPU AGAIN WOULD TAKE (wake_price): PAST THAT, SLEEPING AND
// BEING WOKEN COSTS LESS THAN STAYING UP, AND A CPU AWAKE FOR NOTHING SPENDS
// THE POWER BUDGET THE BUSY ONES SHARE (STOLET, PETER AND KAUFMANN, "IDLE
// CYCLES ARE NOT WASTED CYCLES", arXiv:2607.16408, 2026). ONE CACHE LINE A
// CPU, WRITTEN BY THAT CPU ALONE. first IS HERE AND NOT IN THE WALK'S STATE:
// bpf_loop's CALLBACK IS VERIFIED TO CONVERGENCE OVER THAT STATE, AND IT MUST
// NOT GROW.
struct steal_look {
	u64 left_at;
	u64 until;
	bool first;
} __attribute__((aligned(64)));
static struct steal_look steal_look[MAX_CPUS];

// THE OSCILLATOR-ADAPTED TARGET
// A LANE SERVED PAST THE LIVE TARGET IS A RESCUE (rescue_served), AND THE
// RESCUE COUNT DRIVES THE TARGET, WHICH FOLLOWS THE FULL DAMPED HARMONIC
// OSCILLATOR EQUATION:
//   ẍ + 2γẋ + ω₀²(x - c_eq) = F(t)
// F(t):    RESCUE-DRIVEN NEGATIVE IMPULSE (ACT ON WAITS SOONER)
// 2γẋ:    DAMPING (BIT-SHIFT VELOCITY DECAY)
// ω₀²x:   SPRING (RESTORING TOWARD R_eff EQUILIBRIUM c_eq)
// BUTTERWORTH DAMPING, ζ ≈ 0.707 -> spring_shift = 2*damping_shift + 1.
// ALL OSCILLATOR PARAMETERS (DAMPING, SPRING, PULL SCALE, VELOCITY CAP,
// EQUILIBRIUM, TARGET FLOOR/MAX) ARE TAU-DERIVED AT init() AND
// RE-DERIVED ON EVERY NEW TOPOLOGY VIA apply_tau_scaling().
// REFERENCE: CoDel, KATHLEEN NICHOLS AND VAN JACOBSON, "CONTROLLING QUEUE
// DELAY", ACM QUEUE 2012, AND RFC 8289, "CONTROLLED DELAY ACTIVE QUEUE
// MANAGEMENT" (NICHOLS, JACOBSON, McGREGOR AND IYENGAR, 2018); THE TARGET'S
// MOTION IS A DAMPED HARMONIC OSCILLATOR.
#define OSCILLATOR_PULL_NS  8000     // BASE TIGHTEN IMPULSE

// TAU-SCALED CONSTANTS (SET IN apply_tau_scaling())
static u32 oscillator_damping_shift;      // VELOCITY DECAY SHIFT (2γ TERM)
static u32 oscillator_spring_shift;       // SPRING RESTORE SHIFT (ω₀² TERM).
                                          // SET TO 2*damping_shift + 1 IN
                                          // apply_tau_scaling(): ζ ≈ 0.707,
                                          // ~4.3% STEP-RESPONSE OVERSHOOT.
static u32 oscillator_pull_scale;         // RESCUE IMPULSE MULTIPLIER
static s64 oscillator_velocity_cap;       // VELOCITY CLAMP
static u64 codel_target_floor_ns;         // CORE-SCALED FLOOR FOR TARGET
static u64 codel_target_ns;               // THE LIVE TARGET, THE OSCILLATOR'S POSITION
static s64 oscillator_velocity_ns;        // DAMPED OSCILLATION VELOCITY
static u64 prev_rescue_snapshot;       // LAST-SEEN RESCUE COUNT
static u64 global_rescue_count;        // ATOMIC CROSS-CPU RESCUE ACCUMULATOR
static bool osc_reset_req;             // SET BY cpu_offline(), SERVED BY THE CPU-0
                                       // TICK: FORGET THE RESCUES COUNTED SO FAR
                                       // AND STOP THE VELOCITY

// OSCILLATOR ENVELOPE: A DECAYED ENERGY RESERVOIR DRIVING THE OSCILLATOR'S OWN
// RECOMPUTE CADENCE. FULL EVERY-TICK WHEN HOT, A GRADED BAND BELOW THE RELEASE
// THRESHOLD, A TRUE PARK BELOW THE PARK THRESHOLD -- ZERO ARITHMETIC, TARGET
// PINNED AT ITS CLOSED-FORM FIXED POINT. CPU-0 TICK IS THE SINGLE WRITER;
// DISPATCH READS codel_target_ns WITH NO KNOWLEDGE THE ENVELOPE EXISTS.
#define OSC_ENV_DECAY_SHIFT     3    // RESERVOIR DECAY: env -= env >> 3 PER UPDATE
#define OSC_ENV_GRADED_DIV      4    // GRADED BAND: RECOMPUTE EVERY 4TH TICK
#define OSC_ENV_HEARTBEAT_TICKS 1024 // MAX-PARK SAFETY VALVE (~1s @ 1kHz, ~4s @ 250Hz)
static u64 osc_env_energy;           // DECAYED disp^2 + v^2 RESERVOIR
static u32 osc_env_skip;             // GRADED-BAND CADENCE DIVIDER
static bool osc_env_parked;          // OSCILLATOR PARKED AT EQUILIBRIUM
                                     // (bool, NOT u32: LLVM GlobalOpt SHRINKS A
                                     // 0/1-ONLY INTERNAL GLOBAL TO 1 BYTE WHILE
                                     // BTF KEEPS THE 4-BYTE TYPE -- THE KERNEL
                                     // REJECTS THE .bss DATASEC SIZE MISMATCH)
static u64 osc_env_park_ticks;       // TICKS SPENT PARKED (HEARTBEAT CAP)

// THE UN-PARK, CALLED FROM THE CPU-0 TICK ALONE, WHEN ITS PARKED DETECTOR
// SEES A RESCUE, A MOVED EQUILIBRIUM OR THE HEARTBEAT. RE-PRIMES THE RESERVOIR
// ABOVE RELEASE SO A BURST CANNOT IMMEDIATELY RE-PARK, AND RESETS THE
// GRADED-BAND DIVIDER AND HEARTBEAT. DOES NOT TOUCH oscillator_velocity_ns OR
// codel_target_ns. EVERY PIECE OF OSCILLATOR AND ENVELOPE STATE HAS THE CPU-0
// TICK AS ITS ONE WRITER; THE REST OF THE PROGRAM ADDS TO global_rescue_count
// AND RAISES osc_reset_req.
static __always_inline void osc_env_unpark(void)
{
	u64 env_floor = (1ULL << (2 * oscillator_damping_shift)) +
			(1ULL << (2 * oscillator_spring_shift));
	u64 env_release = env_floor << (OSC_ENV_DECAY_SHIFT + 2);
	osc_env_parked = false;
	osc_env_park_ticks = 0;
	osc_env_skip = 0;
	osc_env_energy = env_release << 1;
}

// THE OSCILLATOR'S CEILING, tau-DERIVED IN apply_tau_scaling(). THE INITIAL
// VALUE IS THE PRE-tau FALLBACK.
static u64 codel_target_max_ns = 2000000ULL;

// TAU-SCALING: THE LAST topo.generation APPLIED. EVERY TICK COMPARES IT WITH
// THE LOADER'S; ON A NEW ONE ALL THE STATICS topo FEEDS ARE RE-DERIVED. ZERO
// MEANS THE LOADER HAS NOT WRITTEN YET AND THE FALLBACK CONSTANTS STAND.
static u64 last_topo_generation;

// R_eff-DERIVED CODEL EQUILIBRIUM TARGET. SET FROM topo.codel_eq_ns IN
// apply_tau_scaling() (CO-LOCATED WITH tau, SAME WRITE TRIGGER). DRIVES
// THE OSCILLATOR'S SPRING (RESTORING TERM) -- WITHOUT IT THE OSCILLATOR
// HAS NO EQUILIBRIUM AND CAN ACCUMULATE OPEN-LOOP DRIFT.
// FALLBACK 2MS UNTIL RUST WRITES; SAME ORDER AS codel_target_max_ns.
static u64 codel_seed_ns = 2000000ULL;

// USER EXIT

UEI_DEFINE(uei);

// MAPS

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct panda_stats);
} stats_map SEC(".maps");

// THE RANK AND THE TWO DOMAIN MAPS ARE DECLARED AT THEIR CEILINGS AND RESIZED
// BY THE LOADER BEFORE LOAD TO THE BOX'S CPU COUNT. A LOOKUP PAST THE RESIZED
// END RETURNS NULL, WHICH EVERY WALK TREATS AS THE SENTINEL.

// CACHE DOMAIN MAP: l2_domain[cpu] = group_id
// POPULATED BY RUST AT STARTUP FROM SYSFS TOPOLOGY
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__type(key, u32);
	__type(value, u32);
} cache_domain SEC(".maps");

// EMERGENT DOMAIN MAP: cpu_domain[cpu] = DOMAIN ID FROM THE MIN-CONDUCTANCE
// TREE, PARTITIONED AT L3 GRANULARITY. THE WALKS KEEP A TASK'S WORK INSIDE ONE
// AND THE SCATTER COUNTERS COUNT CROSSINGS OF ONE.
// POPULATED BY RUST AT TOPOLOGY DETECT; READ BY cpu_domain_of().
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__type(key, u32);
	__type(value, u32);
} cpu_domain SEC(".maps");

// RESISTANCE AFFINITY MAP: PER-CPU RANKED PLACEMENT TARGETS
// affinity_rank[cpu * MAX_AFFINITY_CANDIDATES + slot] = target_cpu
// SORTED BY THE CACHE RUNG THE PAIR SHARES, THEN BY ASCENDING EFFECTIVE
// RESISTANCE (LAPLACIAN PSEUDOINVERSE): THE SMT SIBLING, THE OWN L3, THE OTHER
// L3s. A CPU'S OWN L3 IS AN UNBROKEN PREFIX OF ITS ROW, SO A WALK THAT STOPS AT
// THE FIRST PEER OUTSIDE IT HAS WALKED ALL OF IT, AND THE MOVE CLASS
// (move_class) NEVER FALLS ALONG A ROW. POPULATED BY RUST AT STARTUP FROM THE
// EXACT R_eff COMPUTATION.
// SENTINEL: (u32)-1 MARKS END OF VALID ENTRIES.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS * MAX_AFFINITY_CANDIDATES);
	__type(key, u32);
	__type(value, u32);
} affinity_rank SEC(".maps");

// THE STEAL WALKS' RATE LIMIT, ONE WINDOW FOR THE SEAT STEAL AND THE LANE
// STEAL: PER-CPU TIMESTAMP OF A BUSY CPU'S LAST STEAL SCAN.
// PERCPU SO IT IS THIS-CPU-LOCAL -- NO CROSS-CPU COHERENCE TRAFFIC. THE PEER
// WALK (affinity_rank + EACH PEER'S QUEUE CLOCK) IS THE DOMINANT PER-DISPATCH
// CACHE COST UNDER WAKE-HEAVY LOADS; GATING IT TO ONE SCAN PER codel_target
// COLLAPSES THAT COST WITHOUT MISSING STEALABLE WORK (BACKLOG CAN'T AGE PAST
// THE STEAL THRESHOLD FASTER THAN THE THRESHOLD ITSELF).
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} last_steal_scan SEC(".maps");


// PER-TASK CONTEXT

struct task_ctx {
	u64 last_woke_at;    // THE WAKE THIS RUN ENDS. ONE JOB, WAKE LATENCY: STAMPED
	                     // IN runnable(), READ AND CLEARED IN running().
	u64 cached_weight;
	u64 avg_run_ns;      // THE RUN HABIT: EWMA OF SERVICE PER RUN, NS. 0 = NEVER
	                     // RAN; SEEDED ON THE FIRST SAMPLE IN stopping().
	u64 wait_since;      // WHEN THIS QUEUE WAIT BEGAN; 0 = NOT WAITING. STAMPED ON
	                     // THE FIRST INSERT AFTER A RUN, PRESERVED ACROSS REQUEUES,
	                     // CLEARED IN running() AND quiescent(). THE SOJOURN BASE.
	u64 queued_on;       // DSQ ID + 1 OF THE QUEUE THIS TASK SITS ON, 0 = NONE.
	                     // SET ON INSERT, CLEARED BY ITS DEPARTURE.
	u64 wake_svc_ns;     // SERVICE SINCE THIS TASK LAST WOKE: ZEROED IN runnable(),
	                     // ADVANCED IN stopping(). enqueue's RESUME READS IT
	                     // AGAINST ONE LIVE TARGET.
	u64 run_exec_at;     // p->se.sum_exec_runtime AT running(). THE SERVICE LEDGER'S
	                     // BASE: stopping() DIFFS IT FOR TIME THE TASK ACTUALLY RAN,
	                     // WHICH IS ELAPSED MINUS THE IRQ TIME INSIDE THE WINDOW.
	u64 cut_at;          // WHEN THIS TASK WAS LAST SEATED BY A CUT; 0 = NO CUT
	                     // SINCE ITS LAST enqueue. STAMPED IN seat_task, READ AND
	                     // CLEARED AT enqueue's TOP. SEE CUT_SELF_KICK_NS.
	u32 standing_runs;   // CONSECUTIVE RUNS THAT CONSUMED A FULL codel_target_ns.
	                     // A SERVICE LEDGER, NOT AN ESTIMATOR: IT RECORDS WHAT WAS
	                     // RENDERED, NEVER GUESSES WHAT THE TASK IS. MAINTAINED IN
	                     // stopping(); RESET BY ANY SHORT RUN.
	s32 last_waker_pid;  // PID OF THE TASK THAT MOST RECENTLY WOKE THIS ONE.
	                     // KEYED ON IDENTITY, NOT CPU: A PID SURVIVES A
	                     // PARTNER'S MIGRATION. -1 = NONE SEEN YET.
	u32 same_waker_runs; // CONSECUTIVE WAKES FROM last_waker_pid, SATURATING. A
	                     // LEDGER OF WHAT HAPPENED, NOT A RATE -- THE SAME SHAPE
	                     // AS standing_runs. RESET BY A WAKE FROM ANOTHER PID.
	u64 awake_since;     // WHEN THIS TASK LAST WOKE. STAMPED IN runnable(), COPIED TO
			     // ITS SEAT IN running() FOR seat_spent().
	u32 wake_waker;      // PID + 1 OF THIS WAKE'S WAKER, 0 = NONE. STAMPED IN
	                     // select_cpu, WHERE THE WAKER IS current, FOR enqueue,
	                     // WHICH A QUEUED WAKEUP RUNS ON THE WAKEE'S CPU; CLEARED
	                     // IN running().
	s32 last_wakee_pid;  // PID THIS TASK MOST RECENTLY WOKE: THE WAKER'S SIDE OF
	                     // THE LEDGER. -1 = NONE YET.
	u32 same_wakee_runs; // CONSECUTIVE WAKES OF last_wakee_pid BY THIS TASK,
	                     // SATURATING. A 1:1 EXCHANGE CLIMBS IT; A PRODUCER
	                     // WAKING ITS WORKERS IN TURN RESETS IT EVERY WAKE.
	u32 run_wakes;       // WAKES THIS TASK HAS ISSUED IN ITS CURRENT RUN, COUNTED
	                     // IN fanout_wake() WHERE IT IS current, SATURATING AT
	                     // RUN_WAKES_CAP. FOLDED AND ZEROED IN running().
	u32 avg_run_wakes;   // EWMA OF run_wakes OVER THE RUNS THAT WOKE A TASK, IN
	                     // SIXTEENTHS OF A WAKE. 0 = NO RUN HAS WOKEN ONE YET.
	s32 last_cpu;        // LAST CPU THIS TASK RAN ON (FOR CACHE AFFINITY)
	u32 handoff_seat;    // DSQ ID + 1 OF A DIRECT HAND-OFF'S SEAT, WHOSE CLOCK running()
	                     // WRITES ON THAT CPU; 0 = NONE. SEE seat_handoff_fast.
	s32 home_cpu;        // STABLE PLACEMENT HOME: PINNED TO THE FIRST CPU THE
	                     // TASK RAN ON; NEVER CHASES last_cpu. WARM-STAY ANCHOR
	                     // SO THE TASK RETURNS HOME INSTEAD OF DRIFTING. THE
	                     // RESTORING FORCE -- SEE THE ANCHOR IN warm_seat_pick.
	u8  dispatch_path;   // 0=IDLE, 1=HARD_KICK, 2=SOFT_KICK
	u16 resumed;         // SLOT + 1 OF THE LANE THIS TASK WAS RESUMED AT THE HEAD OF
	                     // (enqueue's LAST TIER), 0 = NONE. CLEARED IN
	                     // qclock_depart, WHICH TAKES IT OFF THAT LANE'S RECORD.
	u8  ran_since_wake;  // is_wakeup = !ran_since_wake; SET 1 IN running(), 0 ON WAKE
	u8  sync_wake;       // THIS WAKE CARRIED SCX_WAKE_SYNC. SET IN select_cpu, WHICH
	                     // RUNS BEFORE enqueue ON THE SAME WAKE; CLEARED IN running().
	u8  fanout_wake;     // THIS WAKE CAME FROM A FAN-OUT WAKER (fanout_wake()). SET
	                     // IN select_cpu WITH sync_wake; CLEARED IN running().
	u8  burst_answer;    // THIS SYNC WAKE ANSWERS THE WAKEE'S BURST (burst_answers).
	                     // SET IN select_cpu WITH sync_wake; CLEARED IN running().
	u8  waker_stays;     // A WAKE THAT SKIPPED select_cpu, A PINNED USER TASK'S,
	                     // WHOSE WAKER wake_waker NAMES AND IS PRICED AS STAYING ON
	                     // ITS CPU (waker_staying): ISSUED BY A TASK (wake_by_task)
	                     // AND NOT ITS WAKER'S ANSWER (wake_answers). 0 FOR EVERY
	                     // WAKE select_cpu STAMPED, FOR A KERNEL THREAD, FOR A FORK
	                     // AND FOR A WAKE ISSUED INSIDE AN INTERRUPT.
	                     // SET IN enqueue; CLEARED IN running(). SEE seat_cut.
	u8  woke_idle;       // HANDED OFF TO AN IDLE CPU WITH AN EMPTY QUEUE: running()
	                     // TAKES ITS WAIT AS THAT CPU'S WAKE COST AND CLEARS IT.
	                     // SET BY seat_handoff_fast AND seat_task's HAND-OFF.
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

// HELPERS

// THE L3 OF A CPU, FROM cpu_domain.
static __always_inline u32 cpu_domain_of(s32 cpu)
{
	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return 0;
	u32 key = (u32)cpu;
	u32 *cd = bpf_map_lookup_elem(&cpu_domain, &key);
	return cd ? *cd : 0;
}

// THE MOVE'S PRICE. A WAKE STAYS ON A WARM, NEAR CORE UNLESS WAITING THERE COSTS
// MORE THAN THE MOVE, AND THE MOVE IS PRICED BY WHAT IT IS MEASURED TO COST ON
// THIS BOX, NEVER BY A MODEL OF THE TOPOLOGY. TWO PARTS, EACH MEASURED BY THE
// CPU A MOVE LANDS ON:
//   THE WAKE    WAKING AN IDLE CPU COSTS ITS WAKEE THE SPAN FROM THE HAND-OFF TO
//               ITS SWITCH-IN THERE, AND IT TAKES POWER BUDGET FROM THE BUSY
//               CORES (STOLET, PETER AND KAUFMANN, "IDLE CYCLES ARE NOT WASTED
//               CYCLES", arXiv:2607.16408, 2026).
//   THE REFILL  A MOVED TASK'S FIRST RUN TAKES LONGER THAN ITS HABIT BY WHAT THE
//               MOVE COST IT IN REMOTE FETCHES, COLD PREDICTORS AND PREFETCHERS,
//               WEIGHED AGAINST THE LOCAL QUEUEING IT SAVED (NG, LIVNEH AND
//               OTHERS, "AFFINITY TAILOR", arXiv:2604.27915, 2026), BY THE
//               MOVE'S DISTANCE CLASS.
// THE CLASS IS THE CACHE TWO CPUs SHARE, THE RANK'S OWN LADDER: THE SAME CPU, AN
// L2 (THE SMT SIBLING), THE L3, NONE.
#define MOVE_STAY        0
#define MOVE_L2          1
#define MOVE_L3          2
#define MOVE_FAR         3
#define MOVE_CLASSES     4

static __always_inline u32 move_class(s32 from, s32 to)
{
	if (from == to)
		return MOVE_STAY;
	if ((u32)from >= nr_cpu_ids || (u32)to >= nr_cpu_ids)
		return MOVE_FAR;
	u32 a = (u32)from, b = (u32)to;
	u32 *la = bpf_map_lookup_elem(&cache_domain, &a);
	u32 *lb = bpf_map_lookup_elem(&cache_domain, &b);
	if (la && lb && *la == *lb)
		return MOVE_L2;
	return cpu_domain_of(from) == cpu_domain_of(to) ? MOVE_L3 : MOVE_FAR;
}

// THE PRICES, MEASURED BY EACH CPU FROM THE MOVES AND THE WAKES THAT LAND ON IT,
// EACH A MEDIAN. AVERAGES OF THE SAME SAMPLES READ 7 us FOR THE WAKE, PULLED UP
// BY DEEP IDLE EXITS, AND 40 us FOR EVERY CLASS, PULLED UP BY LONG RUNS MOVED
// BESIDE A BUSY SIBLING, WHERE THE WAKE IS 2 us AT THE MEDIAN AND helicoprion's
// PAIRS RUN 0.7, 1.3 AND 3.7 us LONGER THAN A STAY ON THEIR FIRST RUN AFTER A
// MOVE TO THE SIBLING, THE L3 AND THE OTHER L3. TWO LINES A CPU, EACH WRITTEN BY
// THAT CPU ALONE: THE SAMPLES MOVE move_cost ON EVERY WAKE AND RUN THAT LANDS
// THERE, AND ITS TICK QUOTES WHAT THEY PRICE ON move_quote, WHICH EVERY PEER
// READS, SO A WALK PRICING A PEER READS A LINE THAT MOVES ONCE A TICK AND NOT
// ONCE A RUN.
//   refill  THE MEDIAN OF A FIRST RUN LESS ITS HABIT, BY CLASS, SIGNED
//   wake    THE MEDIAN SPAN FROM A HAND-OFF WHILE THIS CPU IDLED TO THE RUN
//   seen    BIT k: CLASS k HAS A SAMPLE
//   price   WHAT A MOVE OF EACH CLASS COSTS OVER A STAY; 0 FOR A STAY
struct move_cost {
	s32 refill[MOVE_CLASSES];
	u32 wake;
	u8 seen;
} __attribute__((aligned(64)));
static struct move_cost move_cost[MAX_CPUS];

struct move_quote {
	u32 price[MOVE_CLASSES];
	u32 wake;
} __attribute__((aligned(64)));
static struct move_quote move_quote[MAX_CPUS];

// ONE STEP OF A STREAMING MEDIAN: TOWARD THE SAMPLE BY AN EIGHTH OF THE
// ESTIMATE, AT LEAST 1 ns AND NEVER PAST THE SAMPLE. IT COMES TO REST WHERE HALF
// THE SAMPLES FALL ON EACH SIDE, WHATEVER THEIR TAILS.
static __always_inline s32 median_step(s32 m, s32 x)
{
	s32 step = (m < 0 ? -m : m) >> EWMA_SHIFT;
	if (step < 1)
		step = 1;
	if (x > m)
		return x - m < step ? x : m + step;
	if (x < m)
		return m - x < step ? x : m - step;
	return m;
}

static __always_inline u64 wake_price(s32 cpu)
{
	return (u32)cpu < nr_cpu_ids ? move_quote[cpu_slot((u32)cpu)].wake : 0;
}

// WHAT A MOVE OF CLASS k ONTO cpu COSTS THE TASK MOVED: 0 UNTIL cpu HAS
// MEASURED A MOVE OF THAT CLASS OR A NEARER ONE.
static __always_inline u64 move_price(s32 cpu, u32 k)
{
	return (u32)cpu < nr_cpu_ids
		? move_quote[cpu_slot((u32)cpu)].price[k & (MOVE_CLASSES - 1)] : 0;
}

// THE WAKE'S SAMPLE, TAKEN IN running() ON THE CPU WOKEN AND SEEDED BY ITS
// FIRST. A SAMPLE PAST THE BAND IS NO WAKE'S AND IS CLAMPED THERE.
static __always_inline void wake_cost_sample(u32 cpu, u64 span, u64 cap)
{
	struct move_cost *mc = &move_cost[cpu_slot(cpu)];
	if (span > cap)
		span = cap;
	mc->wake = mc->wake ? (u32)median_step((s32)mc->wake, (s32)span) : (u32)span;
}

// THE REFILL'S SAMPLE, FILED BY stopping() ON THE CPU THE RUN ENDED ON: A RUN
// THAT WAS ITS WAKE'S WHOLE SERVICE AND ENDED BY BLOCKING, SO ITS SERVICE IS THE
// WORK IT HAD AND NOT A SLICE OR WHAT A PREEMPT LEFT, READ AGAINST ITS HABIT
// WITHIN A BAND EITHER WAY, UNDER THE CLASS OF THIS CPU FROM THE ONE ITS LAST
// RUN ENDED ON, AND SEEDED BY THE CLASS'S FIRST.
static __always_inline void move_sample(s32 from, u32 here, u64 svc, u64 habit,
					u64 band)
{
	s64 d = (s64)svc - (s64)habit;
	if (d > (s64)band)
		d = (s64)band;
	if (d < -(s64)band)
		d = -(s64)band;
	u32 k = move_class(from, (s32)here) & (MOVE_CLASSES - 1);
	struct move_cost *mc = &move_cost[cpu_slot(here)];
	mc->refill[k] = (mc->seen & (1U << k)) ? median_step(mc->refill[k], (s32)d)
					       : (s32)d;
	mc->seen |= 1U << k;
}

// THE QUOTE, WRITTEN BY THIS CPU'S TICK WHERE IT CHANGED. A RUN THAT STAYED IS
// THE CONTROL EACH MOVED CLASS IS PRICED OVER, 0 UNTIL ONE IS FILED: THE HABIT
// IS THE RUN'S OWN AVERAGE. A FARTHER MOVE LOSES EVERY CACHE A NEARER ONE
// LOSES, SO ITS PRICE IS NEVER QUOTED BELOW THE NEARER ONE'S, AND A WALK DOWN
// THE RANK MEETS THEM IN ORDER.
static __always_inline void move_quote_publish(u32 cpu)
{
	struct move_cost *mc = &move_cost[cpu_slot(cpu)];
	struct move_quote *mq = &move_quote[cpu_slot(cpu)];
	u8 seen = mc->seen;
	s32 base = (seen & (1U << MOVE_STAY)) ? mc->refill[MOVE_STAY] : 0;
	u32 floor = 0;
	#pragma unroll
	for (u32 j = MOVE_L2; j < MOVE_CLASSES; j++) {
		s32 r = mc->refill[j];
		u32 p = ((seen & (1U << j)) && r > base) ? (u32)(r - base) : 0;
		if (p < floor)
			p = floor;
		floor = p;
		if (mq->price[j] != p)
			mq->price[j] = p;
	}
	if (mq->wake != mc->wake)
		mq->wake = mc->wake;
}

// A CPU'S LANE, ITS SECOND DSQ, NUMBERED AFTER EVERY SEAT.
static __always_inline u64 lane_dsq(u32 cpu)
{
	return nr_cpu_ids + (u64)cpu;
}

// THE QUEUE A DSQ ID NAMES, OR NULL FOR AN ID THIS SCHEDULER DOES NOT OWN.
static __always_inline struct queue_clock *qclock_of(u64 dsq)
{
	if (dsq < nr_cpu_ids)
		return &pcpu_qclock[cpu_slot(dsq)];
	if (dsq < 2 * (u64)nr_cpu_ids)
		return &lane_qclock[cpu_slot((u32)(dsq - nr_cpu_ids))];
	return NULL;
}

// A TASK LEAVES THE QUEUE IT SAT ON. ran: IT LEFT TO RUN, SO ITS WAIT IS A
// SOJOURN. A TASK REMOVED UNRUN (SLEEP, EXIT, SETAFFINITY) IS PROGRESS ONLY.
static __always_inline void qclock_depart(struct task_ctx *tctx, u64 now, bool ran)
{
	if (!tctx)
		return;
	// A RESUMED TASK LEAVES ITS LANE'S HEAD. THE NEXT OF THEM, IF ANY, IS READ
	// AS WAITING FROM NOW: ITS OWN ARRIVAL IS NOT KEPT, AND THE ERROR RUNS
	// TOWARD LEAVING IT FOR ITS OWN CPU, NEVER TOWARD A WAIT THAT GROWS.
	if (tctx->resumed) {
		struct queue_clock *rq =
			&lane_qclock[(u32)(tctx->resumed - 1) & (MAX_CPUS - 1)];
		tctx->resumed = 0;
		if (__sync_sub_and_fetch(&rq->resumed_n, 1) != 0)
			rq->resumed_since = now;
	}
	if (!tctx->queued_on)
		return;
	struct queue_clock *q = qclock_of(tctx->queued_on - 1);
	tctx->queued_on = 0;
	if (!q)
		return;
	__sync_fetch_and_add(&q->departures, 1);
	q->progress_ns = now;
	if (ran && tctx->wait_since && now > tctx->wait_since)
		q->last_sojourn_ns = now - tctx->wait_since;
}

// A TASK JOINS dsq. ONE STILL RECORDED ON ANOTHER QUEUE LEFT IT BY A PATH THAT
// NEVER REPORTED, SO THAT DEPARTURE IS ACCOUNTED FIRST AND NO COUNT STRANDS. AN
// ARRIVAL INTO AN EMPTY QUEUE STARTS ITS PROGRESS CLOCK AND FORGETS THE LAST
// BUSY PERIOD'S SOJOURN.
static __always_inline void qclock_arrive(struct task_ctx *tctx, u64 dsq, u64 now)
{
	if (!tctx) {
		if (!untracked_queued)
			untracked_queued = true;
		return;
	}
	qclock_depart(tctx, now, false);
	struct queue_clock *q = qclock_of(dsq);
	if (!q)
		return;
	u64 before = __sync_fetch_and_add(&q->arrivals, 1);
	if (before <= q->departures) {
		q->progress_ns = now;
		q->last_sojourn_ns = 0;
	}
	tctx->queued_on = dsq + 1;
}

// HOW LONG THE OLDEST WORK ON q HAS WAITED. 0 WHEN EMPTY, ELSE THE LATEST
// DEPARTURE'S SOJOURN PLUS THE TIME SINCE THE QUEUE LAST MADE PROGRESS. THE
// QUEUE IS ORDERED OLDEST-FIRST, SO THE HEAD NOW WAITING CLAIMED NO EARLIER THAN
// THE TASK THAT LAST LEFT: ITS WAIT IS AT MOST THAT TASK'S SOJOURN PLUS THE TIME
// SINCE IT LEFT. A FLOWING QUEUE READS ITS SHORT SOJOURNS, A STANDING ONE ITS
// LONG ONES, AND A STALLED ONE GROWS BY THE STALL.
static __always_inline u64 queue_wait(const struct queue_clock *q, u64 now)
{
	if (!q || q->arrivals <= q->departures)
		return 0;
	u64 p = q->progress_ns;
	u64 stall = now > p ? now - p : 0;
	return q->last_sojourn_ns + stall;
}

// HOW LONG THE TASK RESUMED AT A LANE'S HEAD HAS WAITED THERE, 0 WITH NONE.
// IT IS THE LANE'S HEAD, SO IT IS THE TASK A STEAL WOULD TAKE AND THE ONE THE
// LANE'S NEXT SERVE RUNS, AND ITS OWN AGE IS WHAT THOSE ARE PRICED ON.
static __always_inline u64 lane_resumed_wait(const struct queue_clock *lq, u64 now)
{
	u64 since = lq->resumed_since;
	return (lq->resumed_n && now > since) ? now - since : 0;
}

static __always_inline struct panda_stats *get_stats(void);
static __always_inline u64 sweep_band_ns(void);

// A SEAT'S WAIT: ITS QUEUE'S WAIT PLUS WHAT THE RESIDENT HAS LEFT. queue_wait
// SEES QUEUED WORK ONLY, SO A CPU RUNNING ONE TASK WITH AN EMPTY QUEUE READ AS
// FREE TO EVERY SEAT DECISION. p->scx.slice IS THE RESIDENT'S GRANTED TIME
// REMAINING, COUNTED DOWN BY THE KERNEL AT EACH ACCOUNTING POINT: A MEASURED
// UPPER BOUND, NEVER A PREDICTION. A RESIDENT THAT BLOCKS EARLY FREES THE SEAT
// SOONER, SO THE ERROR RUNS TOWARD MOVING AND NEVER TOWARD STRANDING.
// THE RESIDENT'S RUN HABIT SHARPENS THE BOUND: run_expect_ns IS ITS avg_run_ns
// AND run_start_ns WHEN IT TOOK THE CPU, BOTH STAMPED BY running() ON THAT CPU.
// WHILE IT RUNS INSIDE ITS HABIT, WHAT IT HAS LEFT OF THAT HABIT IS TAKEN WHEN
// SHORTER THAN THE GRANT, SO A SEAT WHOSE RESIDENT IS A 240us JOB WORKER READS
// AS FREEING IN MICROSECONDS WHERE THE GRANT ALONE READ A FULL SLICE. A
// RESIDENT PAST ITS HABIT IS NOT BEHAVING LIKE ITS HISTORY, SO THE GRANT
// STANDS. nr_seat_expect_used AND nr_seat_expect_overrun COUNT THE TWO.
// NOTHING IS ADDED FOR THE IDLE TASK, FOR A RESIDENT OUTSIDE sched_ext (ITS
// slice IS STALE), OR FOR self, THE TASK BEING SEATED, WHICH IS STILL CURRENT
// WHEN ITS OWN REQUEUE IS PLACED. THE BAND CAPS THE TERM, SO AN UNBOUNDED
// SLICE CANNOT OVERFLOW THE SUM.
// seat_left IS THE RESIDENT'S TERM ALONE, FOR A CALLER THAT HAS READ THE QUEUE'S
// AND STOPS ON IT FIRST; s IS THE CALLER'S STATISTICS, LOOKED UP ONCE A CALL.
static __always_inline u64 seat_left(s32 cpu, const struct task_struct *self,
				     u64 now, struct panda_stats *s)
{
	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return 0;
	u32 slot = cpu_slot((u32)cpu);
	struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (!curr || curr == self)
		return 0;
	// THE RESIDENT IS READ THROUGH ITS POINTER. scx_bpf_cpu_curr() HANDS
	// BACK AN RCU-PROTECTED task_struct THE VERIFIER LETS A PROGRAM LOAD
	// FROM, EACH FIELD ONE FAULTING LOAD IN THE JIT. BPF_CORE_READ MADE EACH
	// OF THE THREE A bpf_probe_read_kernel HELPER CALL: 24 CALL SITES IN
	// select_cpu AND 9 IN enqueue, THREE ON EVERY BUSY SEAT PRICED. THE SAME
	// THREE FIELDS ARE READ, SO THE PRICE IS UNCHANGED.
	if ((curr->flags & PF_IDLE) ||
	    !(curr->scx.flags & SCX_TASK_QUEUED))
		return 0;
	u64 left = curr->scx.slice;
	u64 expect = run_expect_ns[slot];
	if (expect) {
		u64 start = run_start_ns[slot];
		u64 ran = now > start ? now - start : 0;
		if (ran < expect) {
			u64 rem = expect - ran;
			if (rem < left)
				left = rem;
			if (s)
				s->nr_seat_expect_used += 1;
		} else if (s) {
			s->nr_seat_expect_overrun += 1;
		}
	}
	// THE BAND BOUNDS ANY WAITER'S TIME BEHIND A RESIDENT, SO THE RESIDENT
	// TERM NEVER EXCEEDS IT. A HOG'S EMPTY SEAT PRICES AT ONE BAND, NOT FOUR
	// TARGETS, AND A FAN-OUT WAKE MAY TAKE IT INSTEAD OF STACKING BEHIND OTHER
	// JOBS ON A WORKER'S SEAT. THE CAP AT THE LIVE TARGET ALONE WAS MEASURED
	// AND LOST THE DEEP TAIL; AT THE FLOOR IT HOLDS IT.
	{
		u64 cap = sweep_band_ns();
		if (left > cap)
			left = cap;
	}
	return left;
}

static __always_inline u64 seat_wait(s32 cpu, const struct task_struct *self,
				     u64 now, struct panda_stats *s)
{
	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return 0;
	return queue_wait(&pcpu_qclock[cpu_slot((u32)cpu)], now) +
	       seat_left(cpu, self, now, s);
}

// THE JUDGE. ACTS WHEN THE WAIT REACHES bound. AN UNPACED SITE (pace == 0)
// ACTS EVERY TIME IT ASKS AND NEITHER READS NOR MOVES THE PACED STATE. A PACED
// SITE RUNS CoDel's CONTROL LAW: WHILE THE WAIT STAYS PAST bound EACH ACT
// SCHEDULES THE NEXT AT pace / sqrt(acts), SO A QUEUE THAT KEEPS STANDING IS
// ACTED ON FASTER AND FASTER UNTIL IT DRAINS, AND THE COUNT RESETS THE MOMENT
// THE WAIT FALLS BELOW bound.
static __always_inline bool queue_act(struct queue_clock *q, u64 wait, u64 bound,
				      u64 pace, u64 now)
{
	if (!q)
		return false;
	if (wait < bound) {
		if (pace && q->acts)
			q->acts = 0;
		return false;
	}
	if (!pace)
		return true;
	if (now < q->next_act)
		return false;
	u64 n = q->acts + 1;
	if (n > QCLOCK_ACTS_CAP)
		n = QCLOCK_ACTS_CAP;
	q->acts = n;
	q->next_act = now + pace / qclock_isqrt[n];
	return true;
}

// CROSS-DOMAIN SCATTER BUMP. COUNTS A CROSS-DOMAIN LANDING ON PATH `idx` (XDOM_*)
// WHEN THE TASK'S HOME CPU AND THE CHOSEN CPU SIT IN DIFFERENT cache domains.
// last_home < 0 (NO PRIOR CPU) IS NOT A MIGRATION. FREE-COMPUTE: ONE cpu_domain_of
// COMPARE ON AN ALREADY-TAKEN PLACEMENT BRANCH. SUMMED INTO THE [KNOBS] LINE's
// scatter_pct AND SURFACED PER-RUN BY THE BENCH SUITE.
static __always_inline void cross_domain_bump(struct panda_stats *s, u32 idx,
				      s32 last_home, s32 dst)
{
	if (!s || idx >= XDOM_PATHS || last_home < 0)
		return;
	if (cpu_domain_of(last_home) != cpu_domain_of(dst))
		s->nr_cross_domain[idx] += 1;
}

static __always_inline struct panda_stats *get_stats(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&stats_map, &zero);
}

// THE KNOB SET IS ONE STATIC, DERIVED IN apply_tau_scaling(). THE POINTER IS
// NEVER NULL; CALLERS' NULL TESTS ARE THE LIFTED SHAPE AND COST A COMPARE.
static __always_inline struct tuning_knobs *get_knobs(void)
{
	return &knobs_g;
}

static __always_inline struct task_ctx *lookup_task_ctx(const struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_stor,
				    (struct task_struct *)p, 0, 0);
}

static __always_inline struct task_ctx *ensure_task_ctx(struct task_struct *p)
{
	struct task_ctx zero = {};
	return bpf_task_storage_get(&task_ctx_stor, p, &zero,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
}

// THE IDLE WALK: THE ANCHOR, THEN ITS RANK, NEAREST FIRST, OVER THE ANCHOR'S
// OWN L3 AND NO FURTHER. A TASK'S WORK STAYS ON AS FEW L3s AS IT CAN AND
// LOCALITY COMES AHEAD OF SPREADING: THE WAKE PATH LOOKS FOR AN IDLE CPU IN THE
// TASK'S PREFERRED SET FIRST AND IN THE REST ONLY WHEN NONE IS, WHICH HERE IS
// THE NODE-WIDE PICK THE CALLER FALLS TO (NG, LIVNEH, O'GRADY, DON, DING,
// GROSSMAN, OTERO, KENNELLY, LO AND VILLAVIEJA, "AFFINITY TAILOR",
// arXiv:2604.27915, 2026). NO DEPTH GATE, NO DISPATCH, PURE SEARCH.

// THE WALKS OVER affinity_rank ARE bpf_loop() BODIES, EVERY ONE, AND NONE AN
// OPEN-CODED ITERATOR. THE VERIFIER ENDS AN ITERATOR'S LOOP WHEN A STATE AT ITS
// HEAD EQUALS ONE IT HAS SEEN THERE, AND BEFORE 6.15 IT COMPARES THEM EXACTLY,
// WHAT THE BODY LEFT IN DEAD REGISTERS INCLUDED. A WALK COST IT FOUR TO FIVE
// TIMES WHAT IT COSTS FROM 6.15, AND ON 6.13 select_cpu AND enqueue EACH RAN
// PAST THE MILLION-INSTRUCTION LIMIT WHILE EITHER HELD ONE, WHICHEVER WALK IT
// WAS. A CALLBACK RETURNS TO ONE INSTRUCTION WITH ITS FRAME GONE, SO NOTHING
// DEAD STANDS AT THE HEAD OF THE WALK AND THE COMPILE-TIME BOUND ADDS NO DEPTH.
// WHAT A WALK CARRIES FROM ONE CANDIDATE TO THE NEXT IS ITS ctx.
struct idle_scan_ctx {
	const struct cpumask *allowed;
	const struct cpumask *idle;
	u64 stay;
	u32 base;
	u32 dom;
	s32 src;
	s32 msg;
	s32 found;
};

// ONE CANDIDATE OF THE IDLE WALK. RETURN 1 STOPS THE WALK, RETURN 0 ADVANCES
// IT.
static int idle_scan_step(u32 i, void *ctx_)
{
	struct idle_scan_ctx *c = ctx_;
	u32 key = c->base + i;
	u32 *val = bpf_map_lookup_elem(&affinity_rank, &key);
	// SENTINEL OR MISSING -> END OF LIST, STOP.
	if (!val || *val == (u32)-1)
		return 1;
	s32 peer = (s32)*val;
	// OFFLINE CPU -> SKIP. THE LOADER'S ROWS HOLD ONLINE CPUs ONLY, BUT IT
	// REWRITES THEM UP TO A SECOND AFTER A HOTPLUG, AND UNTIL THEN A ROW STILL
	// LISTS THE CPU THAT WENT DOWN.
	if (!seat_ok(peer))
		return 0;
	// THE FIRST PEER PAST THE ANCHOR'S L3 ENDS THE WALK: THE ROW HOLDS THAT L3
	// AS ITS PREFIX, SO THE PREFERRED SET HAS BEEN WALKED WHOLE.
	if (cpu_domain_of(peer) != c->dom)
		return 1;
	const struct cpumask *allowed = c->allowed;
	if (allowed && !bpf_cpumask_test_cpu(peer, allowed))
		return 0;
	// THE MOVE'S PRICE AGAINST stay, THE WAKER'S SEAT, AS THE PEER QUOTES IT.
	// THE ROW CLIMBS THE CLASSES AND THEIR PRICES CLIMB WITH THEM, SO A PEER
	// WHOSE OWN REFILL ALREADY COSTS THE SEAT ENDS THE WALK; ONE WHOSE WAKE TIPS
	// IT IS PASSED WITHOUT ITS IDLE BIT. A WALK WITH NO SEAT TO PRICE READS NO
	// QUOTE.
	if (c->stay != (u64)-1) {
		u64 refill = move_price(peer, move_class(c->src, peer));
		if (refill >= c->stay)
			return 1;
		if (c->msg >= 0)
			refill += move_price(peer, move_class(c->msg, peer));
		if (refill + wake_price(peer) >= c->stay)
			return 0;
	}
	const struct cpumask *idle = c->idle;
	if (idle && !bpf_cpumask_test_cpu(peer, idle))
		return 0;
	if (scx_bpf_test_and_clear_cpu_idle(peer)) {
		c->found = peer;
		return 1;
	}
	return 0;
}

// RETURNS THE NEAREST IDLE CPU IN src_cpu's L3, IN RANK ORDER, THAT COSTS LESS
// THAN stay, OR -1 IF NONE DOES. THE CPU IT RETURNS IS CLAIMED: ITS IDLE BIT IS
// CLEAR, SO THE CALLER MUST SEAT THERE.
// src_allowed: THE CALLER ALREADY TESTED src_cpu AGAINST allowed AND IT
// PASSED, SO THE ANCHOR'S MASK TEST IS NOT ASKED A SECOND TIME.
// stay IS (u64)-1 FOR THE WALK EVERY WAKE TAKES: THE ANCHOR IF IDLE, ELSE THE
// NEAREST IDLE CPU IN ITS L3. ANY CPU IT REACHES IS A WARM, NEAR ONE, AND AN
// IDLE ONE STARTS THE WAKEE AT ONCE WHERE A HOLD QUEUES IT THROUGH enqueue
// BEHIND A KICK. PRICED AGAINST STAYING, THE WALK LEFT IDLE CPUs IN REACH FOR
// HOLDS THAT COST MORE THAN THEIR PRICE SAID: helicoprion's IDLE ROUND TRIPS
// FELL FROM 592K A SECOND TO 529K AS THE STAY WAS PRICED MORE FULLY.
// A SYNC WAKE HAS ONE SEAT MORE, ITS WAKER'S, AND stay IS THAT SEAT'S PRICE: AN
// IDLE CPU IS TAKEN ONLY WHILE ITS WAKE AND ITS REFILL COST LESS (IDLE CYCLES
// ARE NOT WASTED CYCLES, arXiv:2607.16408). msg NAMES THE WAKER'S CPU, AND
// EVERY CPU BUT THAT ONE PAYS THE MESSAGE'S REFILL AS WELL, THE ANCHOR
// INCLUDED (KAZEMI AND OTHERS, "GROUPER", arXiv:2609.14123, 2026).
static __always_inline s32 find_idle_by_affinity(s32 src_cpu,
						 const struct cpumask *allowed,
						 bool src_allowed, u64 stay,
						 s32 msg)
{
	if (src_cpu < 0 || (u32)src_cpu >= nr_cpu_ids)
		return -1;

	// THE ANCHOR IS THE FIRST CANDIDATE AND IS TESTED EXPLICITLY. affinity_rank
	// IS BUILT WITH `c != cpu` IN topology.rs affinity_rank, SO src_cpu IS NOT
	// IN ITS OWN RANK AND THE WALK BELOW CANNOT RETURN IT. SLOT 0 IS THE SMT
	// SIBLING, NOT SELF.
	// AN IDLE PEER CANNOT START THE TASK SOONER THAN AN IDLE ANCHOR AND COSTS AN
	// L2 RELOAD OF ~4,500 LLC REFERENCES, SO THE ANCHOR WINS WHEN BOTH ARE IDLE,
	// AND A TIE WITH THE WAKER'S SEAT, UNLESS THAT SEAT COSTS LESS THAN ITS WAKE
	// AND THE MESSAGE'S REFILL.
	u64 msg_refill = (stay != (u64)-1 && msg >= 0)
		? move_price(src_cpu, move_class(msg, src_cpu)) : 0;
	bool src_ok = seat_ok(src_cpu) &&
		      (src_allowed || !allowed || bpf_cpumask_test_cpu(src_cpu, allowed));
	// THE ANCHOR IS CLAIMED AT ONCE, AND THE IDLE MASK IS READ ONLY FOR THE
	// PEERS PAST IT. A CLAIM IS A LOCKED WRITE TO THE ONE LINE EVERY CPU OF BOTH
	// L3s SHARES, PAID FOR A BUSY CPU AS FOR AN IDLE ONE, AND A WALK OVER THE
	// WHOLE L3 MADE ONE PER CANDIDATE: contended's TEN-WAKE FAN-OUT TOOK 49.4 us
	// AT THE MEDIAN AGAINST 47.7 FOR A WALK OF THREE, AND 45.9 WITH THE MASK READ
	// FIRST. WHERE CPUs IDLE THE ANCHOR IS IDLE ON NEARLY EVERY WAKE, AND THE
	// MASK READ BEFORE IT ONLY ADDED ITS CALLS: heavy's FAN-OUT TOOK 25.75 us
	// AGAINST 25.40 CLAIMING THE ANCHOR FIRST, AND ITS JOBS WOKE 0.5 us LATER AT
	// THE MEDIAN.
	if (src_ok &&
	    (stay == (u64)-1 || wake_price(src_cpu) + msg_refill <= stay) &&
	    scx_bpf_test_and_clear_cpu_idle(src_cpu))
		return src_cpu;
	const struct cpumask *idle =
		__COMPAT_scx_bpf_get_idle_cpumask_node(__COMPAT_scx_bpf_cpu_node(src_cpu));

	struct idle_scan_ctx ic = {
		.allowed = allowed, .idle = idle, .stay = stay,
		.base = (u32)src_cpu * MAX_AFFINITY_CANDIDATES,
		.dom = cpu_domain_of(src_cpu),
		.src = src_cpu, .msg = msg, .found = -1,
	};
	bpf_loop(MAX_AFFINITY_CANDIDATES, idle_scan_step, &ic, 0);
	scx_bpf_put_idle_cpumask(idle);
	return ic.found;
}

// DIRECT HAND-OFF. A SEAT THAT IS STILL THE CLAIMED IDLE CPU, WITH NOTHING ON
// ITS PER-CPU DSQ, HAS NO WAIT TO MEASURE AND NOTHING TO STEAL, SO THE WAKEE GOES
// STRAIGHT ONTO ITS LOCAL DSQ INSTEAD OF WAITING FOR ITS ops.dispatch TO PULL IT.
// THE EMPTY TEST KEEPS THE WAKEE FROM JUMPING ANYTHING ALREADY QUEUED THERE. THE
// CALLER STILL RECORDS THE ARRIVAL: running() DEPARTS IT, SO CoDel TIMES THE
// HAND-OFF'S REAL LATENCY.
static __always_inline bool seat_direct(struct task_struct *p, s32 seat,
					s32 claimed, u64 sl, u64 enq_flags)
{
	if (seat != claimed || (u64)seat >= nr_cpu_ids ||
	    scx_bpf_dsq_nr_queued((u64)seat))
		return false;
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)seat, sl, enq_flags);
	return true;
}

// THE CUT, SEATED. A WAKE THAT MAY CUT (wake_cuts) GOES TO ITS SEAT'S LOCAL
// DSQ WITH THE PREEMPT AND THE SEAT IS KICKED, SO IT RUNS AHEAD OF THE SEAT'S
// PER-CPU DSQ: THE RESIDENT'S SLICE IS ZEROED, THE SEAT RESCHEDULES, AND
// NOTHING ON THE PER-CPU DSQ RUNS AHEAD OF IT. THE PER-CPU DSQ IS
// OLDEST-FIRST, SO A KICKED SEAT USED TO PREEMPT ITS RESIDENT AND THEN RUN
// ITS QUEUE AHEAD OF THE WAKE THE KICK WAS FOR, ONE TICK AT A TIME.
// THE PARTNER SEAT KEEPS ITS OWN RULE AND THE WAKER IS NOT PREEMPTED. THE
// CALLER RECORDS THE ARRIVAL ON THE SEAT'S CLOCK AS FOR A HAND-OFF.
// A REMOTE LOCAL DSQ IS A VERDICT THE KERNEL ENFORCES: A SEAT OUTSIDE THE
// TASK'S MASK, OR ANY SEAT BUT ITS OWN FOR A MIGRATION-DISABLED TASK, EJECTS
// THE SCHEDULER. SUCH A WAKE IS REFUSED HERE AND TAKES THE QUEUE INSTEAD, AND
// SO IS ONE WHOSE SEAT IS OFFLINE: THE KERNEL BOUNCES THAT INSERT TO ITS
// GLOBAL DSQ.
// THE CUT STANDS ALONE ON THE LOCAL DSQ, BEHIND A RESIDENT ITS KICK REMOVES.
// THREE SEATS REFUSE IT. A LOCAL DSQ THAT ALREADY HOLDS A TASK. A SEAT WHOSE
// RESIDENT IS THE IDLE TASK, UNLESS THE CUT CAN CLAIM THAT CPU: AN IDLE CPU
// WHOSE BIT IS CLEAR WAS CLAIMED BY ANOTHER WAKE, WHOSE HAND-OFF IS ON ITS WAY
// TO THIS LOCAL DSQ, AND ONE LEFT UNCLAIMED UNDER A CUT IS HANDED A SECOND TASK
// BY THE NEXT WALK. AND A SEAT A HIGHER CLASS HOLDS, WHICH ANSWERS TO NO KICK.
// IN EACH THE WAKE WOULD STAND ON A QUEUE WITH NO CLOCK BEHIND A TASK THE KICK
// DOES NOT REMOVE, AND WAIT OUT ITS WHOLE RUN WHERE NO THIEF, SWEEP OR BAND
// SEES IT: ON A STEAM DECK IN PLAY 260 SUCH WAITS PAST 900 us IN THREE MINUTES,
// A WORKER HANDED TO AN IDLE CPU HELD 1.9 ms BEHIND THE GAME'S MAIN THREAD
// WHILE OTHER CPUs IDLED. claimed IS THE CPU THE CALLER'S OWN WALK CLAIMED,
// WHICH OWES NO SECOND CLAIM. A REFUSED WAKE TAKES THE SEAT'S QUEUE, WHERE THE
// CLOCK, THE STEAL AND THE BAND REACH IT.
// ONE SEAT MORE IS LEFT TO ITS RESIDENT, FOR A USER TASK'S WAKE THAT SKIPPED
// select_cpu: THE SEAT OF THE TASK THAT ISSUED IT, WHILE THAT TASK STAYS (waker,
// ITS PID WHERE enqueue STAMPED ONE, ELSE 0). A TASK WITH ONE ALLOWED CPU IS
// NEVER SHOWN TO select_cpu, SO ITS WAKE CARRIES NO SYNC FLAG AND NO FAN-OUT
// VERDICT, EVERY ONE MAY CUT, AND BESIDE ITS WAKER ON THAT ONE CPU THE CUT TAKES
// THE CPU FROM THE WAKER ITSELF AT EVERY WAKE IT ISSUES. PINNED TO ONE CPU, A
// THREAD SENDING 20,000 KEYS TO ANOTHER RAN 20,024 TIMES WHERE EEVDF RAN IT
// 1,159, AND THE THREAD BEHIND THE PAIR FELL SO FAR BACK THAT ITS PEER DROPPED
// IT. THAT WAKE TAKES THE SEAT'S QUEUE, AHEAD OF EVERY REQUEUE, WHERE THE BAND,
// THE TICK AND THE SWEEP BOUND ITS WAIT AS THEY BOUND A FAN-OUT WAKE'S, AND
// CUT_WAKER TELLS seat_task TO SEND NO PREEMPT WITH IT.
// IT STOPS THERE. FROM A WAKER ABOUT TO BLOCK THE CUT IS THE HAND-OFF, AND A
// PAIR TRADING ONE CPU SKIPS A BLOCK AND A WAKE A HOP: LEFT TO WAIT, A PAIR'S
// ROUND TRIP READ 2 TO 3 us LONGER AT ITS MEDIAN ON 2 CPUs. AND A WAKE
// select_cpu STAMPED KEEPS ITS CUT WHOEVER HOLDS THE SEAT: THE WAKER IT TAKES
// OFF MAKES ROOM FOR WHAT WAITS ON THAT SEAT, AND WITH STAYING WAKERS SPARED
// THERE TOO heavy's JOB WAKE p99 READ 58 us AGAINST 45 OVER TWELVE ROUNDS.
enum cut_how { CUT_REFUSED = 0, CUT_MADE = 1, CUT_WAKER = 2 };

static __always_inline enum cut_how seat_cut(struct task_struct *p, s32 seat,
					     s32 claimed, u32 waker, u64 sl,
					     u64 enq_flags)
{
	if (!seat_ok(seat))
		return CUT_REFUSED;
	if (seat != scx_bpf_task_cpu(p) &&
	    (is_migration_disabled(p) ||
	     !bpf_cpumask_test_cpu(seat, p->cpus_ptr)))
		return CUT_REFUSED;
	if (scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)seat))
		return CUT_REFUSED;
	if (seat != claimed) {
		struct task_struct *res = __COMPAT_scx_bpf_cpu_curr(seat);
		if (res && (res->flags & PF_IDLE)) {
			if (!scx_bpf_test_and_clear_cpu_idle(seat))
				return CUT_REFUSED;
		} else if (res && !(res->scx.flags & SCX_TASK_QUEUED)) {
			return CUT_REFUSED;
		} else if (res && waker && (u32)res->pid == waker) {
			return CUT_WAKER;
		}
	}
	// THE CUT INSERTS WITH THE CALLER'S FLAGS ALONE; THE KICK BELOW CARRIES
	// THE PREEMPT. WITH SCX_ENQ_HEAD | SCX_ENQ_PREEMPT ON THIS INSERT THE
	// prism-scale LATENCY PROBE's p99 READ 1,511 us AND DEADLINE MISSES 22
	// PERCENT AT 12C; WITH THEM OFF, 70 us AND 1.5 PERCENT, PANDEMONIUM's
	// BAND. THE A/B IS ON THE LEDGER.
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)seat, sl, enq_flags);
	// THE FLAG ALONE DOES NOT WAKE THE SEAT; THE WAKE WAITS FOR THE TICK. THE
	// KICK IS THE PREEMPT THAT LANDS. AN INSERT THAT CARRIES SCX_ENQ_PREEMPT
	// PREEMPTS AS THE WAKEE LANDS AND SENDS NONE: A KICK BESIDE IT FOUND THE
	// WAKEE ALREADY RUNNING AND ENDED ITS SLICE, 84,228 TIMES AT 12C AGAINST 87.
	if (!(enq_flags & SCX_ENQ_PREEMPT))
		scx_bpf_kick_cpu(seat, SCX_KICK_PREEMPT);
	return CUT_MADE;
}

// IPC HANDOFF DISCRIMINATOR: TRUE WHEN ONE PID HAS WOKEN THIS TASK PAIR_OBS_MIN
// TIMES CONSECUTIVELY. USED TO FAST-PATH A REQUEUE, WHERE is_wakeup IS FALSE AND
// THE BASELINE MAKES THE TASK WAIT A TICK. WAKES ALREADY FAST-PATH ON is_wakeup.
// THE POPULATION ARMS GRADUALLY -- AT LOAD TIME NOBODY QUALIFIES AND EACH TASK
// EARNS IT BY DEMONSTRATING THE RELATIONSHIP.
// IT IS NOT KWORKER-ONLY AND CARRIES NO TIER TEST. ON AN IPC PING-PONG
// POPULATION IT IS TRUE OF NEARLY EVERYONE NEARLY ALWAYS, SO SIZE EVERY CALLER
// AS IF THE WHOLE WORKLOAD QUALIFIES.
static __always_inline bool is_handoff_partner(const struct task_ctx *tctx)
{
	if (!tctx)
		return false;
	return tctx->same_waker_runs >= PAIR_OBS_MIN;
}

// WHO ISSUED A WAKE. current NAMES THE WAKER ONLY WHERE A TASK ISSUED IT. INSIDE
// A HARD INTERRUPT current IS THE TASK THE INTERRUPT LANDED ON, A TIMER'S EXPIRY
// OR A DEVICE'S COMPLETION ARRIVING OVER WHATEVER RAN, AND WHILE A SOFTIRQ IS
// SERVED IT MAY BE THE WAKER, A LOOPBACK SENDER, OR A BYSTANDER. THE KERNEL COUNTS
// ITS CONTEXT IN THE PREEMPT COUNT (include/linux/preempt.h), ON x86 A PER-CPU
// VALUE: __preempt_count, AND FROM 6.2 TO 6.14 A FIELD OF THE PER-CPU pcpu_hot.
// BOTH ARE ASKED FOR WEAKLY AND THE ONE THE RUNNING KERNEL HAS IS READ, ITS LOW
// 32 BITS, WHICH HOLD EVERY FIELD ON EVERY KERNEL.
// WHICH BITS COUNT HARD INTERRUPTS IS NOT THE SAME ON EVERY KERNEL, AND NO TYPE
// THE PROGRAM CAN ASK FOR SAYS. THROUGH 7.2 THEY ARE BITS 16 TO 19, WITH THE
// NMIs ABOVE THEM AT 20 TO 23. 7.3.6 COUNTS INTERRUPT-DISABLE DEPTH AT 16 TO 23
// AND HAS MOVED HARD INTERRUPTS TO 24 TO 27, THE NMIs ABOVE THOSE. SO THE
// PROGRAM READS IT OFF THE MACHINE: THE TICK RUNS INSIDE A HARD INTERRUPT, AND
// THE FIELD SET THERE IS THE ONE THAT COUNTS THEM (irq_ctx_learn). UNTIL A TICK
// HAS SAID, AND OFF x86, NO WAKE NAMES ITS WAKER AND EACH IS DECIDED AS IT WAS.
// THE SOFTIRQ BEING SERVED IS BIT 8 ON EVERY KERNEL.
#define IRQ_HARD_LOW  0x000f0000u
#define IRQ_HARD_HIGH 0x0f000000u
#define IRQ_CTX_LOW   0x00ff0000u	// HARD INTERRUPTS AT 16 TO 19, NMIs AT 20 TO 23
#define IRQ_CTX_HIGH  0x7f000000u	// HARD INTERRUPTS AT 24 TO 27, NMIs AT 28 TO 30
#define SOFTIRQ_SERVED 0x00000100u
static u32 irq_ctx_bits;

#ifdef bpf_target_x86
extern const int __preempt_count __ksym __weak;

struct pcpu_hot___panda {
	int preempt_count;
} __attribute__((preserve_access_index));

extern struct pcpu_hot___panda pcpu_hot __ksym __weak;
#endif

static __always_inline u32 preempt_count_now(void)
{
#ifdef bpf_target_x86
	if (bpf_ksym_exists(&__preempt_count))
		return (u32)*(const int *)bpf_this_cpu_ptr(&__preempt_count);
	if (bpf_ksym_exists(&pcpu_hot) &&
	    bpf_core_field_exists(pcpu_hot.preempt_count))
		return (u32)((struct pcpu_hot___panda *)
			     bpf_this_cpu_ptr(&pcpu_hot))->preempt_count;
#endif
	return 0;
}

// THE TICK'S READ. THE HIGH FIELD IS CERTAIN AND FINAL: NO KERNEL THAT COUNTS
// HARD INTERRUPTS AT 16 TO 19 SETS A BIT AT 24 TO 27. THE LOW FIELD STANDS ONLY
// UNTIL A TICK READS THE HIGH ONE, SINCE A TICK RUN FOR ANOTHER CPU FROM A
// WORKER IS INSIDE NO INTERRUPT AND MAY STILL CARRY INTERRUPT-DISABLE DEPTH IN
// THE LOW BITS.
static __always_inline void irq_ctx_learn(void)
{
	if (irq_ctx_bits == IRQ_CTX_HIGH)
		return;
	u32 pc = preempt_count_now();
	if (pc & IRQ_HARD_HIGH)
		irq_ctx_bits = IRQ_CTX_HIGH;
	else if (!irq_ctx_bits && (pc & IRQ_HARD_LOW))
		irq_ctx_bits = IRQ_CTX_LOW;
}

// TRUE ONLY WHERE THE WAKE IS KNOWN TO BE A TASK'S OWN: THE FIELD IS LEARNT AND
// THE COUNT SHOWS NO HARD INTERRUPT, NO NMI AND NO SOFTIRQ BEING SERVED.
static __always_inline bool wake_by_task(void)
{
	u32 bits = irq_ctx_bits;

	return bits && !(preempt_count_now() & (bits | SOFTIRQ_SERVED));
}

// WHICH WAKEUP MAY CUT A RESIDENT. A SYNC WAKE IS A HANDOFF: THE WAKER IS ABOUT
// TO BLOCK, SO WHAT REACHES THE WAKEE IS WORK, NOT A DEADLINE. FROM A
// DEMONSTRATED PARTNER THE HANDOFF IS THE CRITICAL PATH OF A 1:1 EXCHANGE AND
// CUTS. FROM ANY OTHER WAKER IT IS ONE OF MANY A PRODUCER FANS OUT, AND CUTTING
// FOR EACH ONE SPLITS THE WAKEE'S WORK INTO ONE-MESSAGE RUNS: EVERY CUT IS A
// SWITCH, A RESUME FOR THE STEAL TO MOVE, AND ANOTHER SLEEP-WAKE CYCLE. THAT
// WAKEE WAITS IN ORDER BEHIND THE RESIDENT, BOUNDED BY THE TICK BAND AND THE
// SWEEP. A TIMER, IRQ OR FORK WAKE IS NEVER SYNC AND ALWAYS CUTS, AND SO MAY A
// WAKE THAT NEVER PASSED THROUGH select_cpu. WHERE THE SEAT A CUT WOULD TAKE IS
// ITS OWN WAKER'S, seat_cut LEAVES IT. A BURST'S ANSWER CUTS (burst_answers):
// THE TASK THAT WOKE THE BURST BLOCKS ON ITS ANSWERS, AND EACH ONE THAT FINDS
// IT BLOCKED IS THE BURST'S CRITICAL PATH, NO MESSAGE OF A BATCH. WAITING IN
// ORDER, ON ipc's 12-CORE FAN-OUT 24 OF THE PARENT'S 82 WAKES WAITED PAST 400
// us BEHIND A HOG, EACH STALLING ITS ROUND'S TWELVE LEAVES.
static __always_inline bool wake_cuts(const struct task_ctx *tctx)
{
	if (!tctx)
		return true;
	if (tctx->fanout_wake)
		return false;
	return !tctx->sync_wake || is_handoff_partner(tctx) || tctx->burst_answer;
}

// A FAN-OUT WAKE. A FUTEX WAKE IS NEVER SYNC, SO wake_cuts LET EVERY ONE CUT,
// AND A PRODUCER WAKING ITS WORKERS CUT A RUNNING TASK FOR EACH. THE WAKEE'S
// LEDGER CANNOT SEE FAN-OUT: EVERY WORKER OF ONE PRODUCER READS AS ITS PARTNER.
// THE WAKER'S SIDE CAN: same_wakee_runs CLIMBS ONLY WHILE IT KEEPS WAKING ONE
// PID. A NON-SYNC WAKE OF A THREAD OF THE WAKER'S OWN PROCESS, FROM A WAKER
// WHOSE LAST WAKES WENT TO OTHERS, IS A FAN-OUT AND WAITS ON ITS SEAT. A FORK
// NEVER IS. MEASURED STATE ONLY; THE LEDGER ADVANCES ON EVERY WAKE.
// A SYNC WAKE IS A FAN-OUT WHERE THE WAKEE'S LEDGER NAMES THE WAKER AS ITS PARTNER
// AND THE WAKER, WHOSE LAST WAKES WENT TO OTHERS, DOES NOT NAME IT BACK, IN ITS
// OWN PROCESS OR OUT OF IT: A PARENT WRITING TO EACH OF ITS CHILDREN'S PIPES IN
// TURN. EACH CHILD'S LEDGER NAMES THE PARENT, SO THE TIGHT SEAT QUEUED EVERY
// CHILD ON THE PARENT'S CPU AND THEY RAN THERE ONE AFTER ANOTHER ONCE IT
// BLOCKED: ON ipc's 12-CORE FAN-OUT 92 PERCENT OF THE LEAVES, THE FIRST WRITTEN
// STARTING 53.5 us AFTER ITS WAKE AT THE MEDIAN AND THE TWELFTH 89.4. THE PARENT
// WRITES ON TO THE REST, SO ITS SEAT IS NO HAND-OFF. THE WAKEE'S LEDGER IS READ
// AS select_cpu's OWN ADVANCE OF IT WILL LEAVE IT.
static __always_inline bool fanout_wake(struct task_struct *p,
					const struct task_ctx *tctx,
					u64 wake_flags)
{
	struct task_struct *waker = bpf_get_current_task_btf();
	struct task_ctx *wc = lookup_task_ctx(waker);
	if (!wc)
		return false;
	if (wc->last_wakee_pid == p->pid) {
		if (wc->same_wakee_runs < PAIR_OBS_CAP)
			wc->same_wakee_runs += 1;
	} else {
		wc->last_wakee_pid = p->pid;
		wc->same_wakee_runs = 0;
	}
	if (wc->run_wakes < RUN_WAKES_CAP)
		wc->run_wakes += 1;
	if ((wake_flags & SCX_WAKE_FORK) || wc->same_wakee_runs >= PAIR_OBS_MIN)
		return false;
	if (wake_flags & SCX_WAKE_SYNC)
		return tctx && tctx->last_waker_pid == waker->pid &&
		       tctx->same_waker_runs + 1 >= PAIR_OBS_MIN;
	return waker->tgid == p->tgid;
}

// THE KICK'S PRICE, ONE DEFINITION FOR EVERY TIER.
// A WAKEUP CUTS WHEN wake_cuts SAYS SO AND OTHERWISE TAKES THE FLOOR -- IT
// CARRIES NO ACCRUED WAIT. A REQUEUE BUYS THE PREEMPT WITH WHAT IT IS OWED:
// wait_since IS STAMPED ON THE FIRST INSERT AFTER A RUN AND PRESERVED ACROSS
// REQUEUES, SO A TASK PASSED OVER N TIMES KEEPS ITS ORIGINAL CLAIM AND RISES AS
// THE CLOCK MOVES. THE JUDGE OF THE QUEUE IT JOINS PACES IT, THE TARGET'S LANE
// FOR A PLAIN REQUEUE (lane) AND ITS SEAT FOR A PARTNER'S: AN OWED REQUEUE
// PREEMPTS AT MOST ONCE PER QUEUE PER TARGET, SHARED WITH EVERY OTHER PREEMPT
// THAT JUDGE PACES. PACED ON THE SEAT'S JUDGE, A REQUEUE BOUND FOR THE LANE
// SPENT THE SEAT'S PACE ON A QUEUE IT NEVER JOINED.
// A CLAIM UNDER THE BOUND ASKS THE JUDGE NOTHING. queue_act() RESETS ITS ACT
// COUNT WHEN THE WAIT IT IS SHOWN IS UNDER THE BOUND, WHICH IS RIGHT FOR A
// QUEUE'S OWN WAIT AND WRONG FOR ONE TASK'S: A HOG REQUEUES EVERY SLICE WITH
// A CLAIM OF ZERO, AND EACH ONE RESET THE COUNT THE SWEEP HAD BUILT ON THAT
// CPU'S SEAT, SO ITS PACE THERE NEVER PASSED THE FIRST ACT. ONLY THE QUEUE'S
// OWN WAIT, READ BY THE SWEEP AND THE TICK, RESETS A JUDGE NOW.
// THE THRESHOLD IS codel_target_ns PLUS THE PRICE OF THE MOVE THAT PUT THE
// REQUEUE ON target, THE REFILL OF ITS CLASS FROM THE CPU THE TASK LAST RAN ON:
// NOTHING FOR ITS OWN CPU, WHERE THE TICK'S LANE NET JUDGES THE SAME WAIT.
// A REFUSED KICK TAKES SCX_KICK_IDLE, WHICH WAKES AN IDLE SEAT AND IS DROPPED
// ON A BUSY ONE BY can_skip_idle_kick(); kick_cpu(cpu, 0) WOULD QUEUE AN IPI
// UNCONDITIONALLY FOR A RESIDENT THE KERNEL KEEPS WHILE IT HAS SLICE.
// THIS BOUNDS WHEN THE PREEMPT FIRES, NEVER WHETHER.
// KICK_NONE IS THE BOTTOM RUNG AND IT IS SILENCE -- THE ABSENCE OF THE CALL,
// DISTINCT FROM FLAG 0, WHICH IS ITSELF A VALID KICK.
#define KICK_NONE ((u64)-1)

// here IS THE CPU RUNNING THE CALLER'S enqueue, own_rq WHETHER THE TASK IS
// ENQUEUED ON here's OWN rq, AND now THE CALLER'S CLOCK.
static __always_inline u64 requeue_kick_flag(const struct task_ctx *tctx,
					     s32 target, bool is_wakeup,
					     bool lane, s32 here, bool own_rq,
					     u64 now)
{
	if (target < 0 || (u64)target >= nr_cpu_ids)
		return SCX_KICK_IDLE;
	// NO RESIDENT TEST. scx_bpf_cpu_curr() IS NEVER NULL FOR A CPU INSIDE
	// nr_cpu_ids -- AN IDLE SEAT'S curr IS ITS IDLE TASK -- SO THE NULL TEST
	// THAT STOOD HERE NEVER RETURNED, AND EVERY PRICED SEAT PAID A KFUNC AND
	// THE SEAT'S rq LINE FOR IT. TIER 2's ENTRY TEST WAS THE SAME CALL.
	// A WAKE THAT MAY NOT CUT, SEATED ON THE CPU RUNNING THIS enqueue AND
	// WOKEN ONTO THAT CPU's OWN rq, SENDS NO KICK: AN IDLE CPU THE WAKE LANDS
	// ON IS RESCHEDULED BY THE WAKE ITSELF, AND A BUSY ONE DROPS THE IDLE KICK.
	if (is_wakeup) {
		if (wake_cuts(tctx))
			return SCX_KICK_PREEMPT;
		return target == here && own_rq ? KICK_NONE : SCX_KICK_IDLE;
	}
	u64 claimed = (tctx && tctx->wait_since && now > tctx->wait_since)
		    ? now - tctx->wait_since : 0;
	u64 owed = codel_target_ns +
		   move_price(target, move_class(tctx ? tctx->last_cpu : target, target));
	if (claimed >= owed &&
	    queue_act(lane ? &lane_qclock[cpu_slot((u32)target)]
			   : &pcpu_qclock[cpu_slot((u32)target)],
		      claimed, owed, codel_target_ns, now))
		return SCX_KICK_PREEMPT;
	// SILENCE IS SAFE FOR A SELF-TARGET AND A BET FOR A PEER. THE PER-CPU DSQ IS
	// A VTIME DSQ KEYED ON wait_since, SO THE REQUEUE ALREADY SITS WHERE IT
	// EARNED AND THE KICK CANNOT IMPROVE THE CHOICE -- ONLY WHETHER ANYONE COMES
	// TO READ THE QUEUE. WE ARE INSIDE enqueue ON THIS CPU AND IT RETURNS INTO
	// THE SCHEDULER, SO THIS CPU REACHES dispatch() ON ITS OWN. A PEER HAS NO
	// SUCH GUARANTEE, AND REFUSING ONE PARKS A RUNNABLE TASK UNTIL THAT CPU
	// DISPATCHES FOR REASONS OF ITS OWN.
	if (target == here)
		return KICK_NONE;
	return SCX_KICK_IDLE;
}

// A CUT'S OWN KICK, MET. seat_cut INSERTS THE WAKEE ON THE SEAT'S LOCAL DSQ
// AND SENDS THE SEAT A PREEMPT KICK, AND THE KICK DOES NOT KNOW WHOM IT WAS
// FOR: WHEN THE SEAT'S RESIDENT BLOCKS BEFORE THE KICK LANDS, THE WAKEE IS
// ALREADY RUNNING WHEN IT DOES, AND THE KICK ZEROES THE WAKEE'S SLICE. IT
// REQUEUES TO ITS LANE, BEHIND WHATEVER TOOK THE CPU, FOR ABOUT A TICK. SO THE
// CUT IS STAMPED TWICE: ON THE TASK, WHEN; ON THE SEAT, FOR WHOM. A TASK
// RESCHEDULED INSIDE THIS WINDOW OF ITS OWN CUT, ON THE SEAT WHOSE LATEST CUT
// WAS FOR IT, WAS PREEMPTED BY THAT CUT'S KICK: dispatch KEEPS IT ON ITS CPU,
// AND ONE THE KERNEL REQUEUES BEHIND A TASK ALREADY ON THE LOCAL DSQ GOES BACK
// TO THAT DSQ's HEAD, WITH NO KICK. THE SEAT'S STAMP IS WHAT KEEPS A SECOND
// CUT HONEST: THE FIRST CUTTER, PREEMPTED BY A LATER CUT ONTO THE SAME SEAT, IS
// NO LONGER THE PID THE SEAT NAMES AND REQUEUES AS ANY RESIDENT DOES.
#define CUT_SELF_KICK_NS 50000ULL

// THE SEAT. EVERY PLACE A TASK IS PUT ON A CPU'S SEAT DOES THE SAME FOUR
// THINGS IN THIS ORDER: HAND IT OFF IF THE SEAT IS THE CLAIMED IDLE CPU WITH
// AN EMPTY QUEUE (seat_direct); CUT IF THE WAKE MAY AND THE SEAT IS ITS OWN
// PER-CPU QUEUE (seat_cut); ELSE INSERT IT ON dsq IN DEADLINE ORDER; RECORD
// THE ARRIVAL ON THAT QUEUE'S CLOCK; AND, ONLY WHEN IT WAS QUEUED, ISSUE THE
// CALLER'S PRICED KICK. THE CALLER DECIDES THE SEAT, THE QUEUE, WHETHER THE
// WAKE MAY CUT AND WHAT THE KICK IS. THE SEVEN SEATS IN select_cpu AND enqueue
// ARE THIS ONE SHAPE.
enum seat_how { SEAT_QUEUED = 0, SEAT_HANDOFF = 1, SEAT_CUT = 2, SEAT_WAITS = 3 };

static __always_inline enum seat_how seat_task(struct task_struct *p,
					       struct task_ctx *tctx, s32 seat,
					       s32 claimed, u64 dsq, u64 sl,
					       u64 dl, bool may_cut, u64 kick,
					       u64 enq_flags, u64 now)
{
	enum seat_how how = SEAT_QUEUED;
	enum cut_how cut = CUT_REFUSED;
	if (seat_direct(p, seat, claimed, sl, enq_flags)) {
		how = SEAT_HANDOFF;
		if (tctx)
			tctx->woke_idle = 1;
	} else if (may_cut && dsq == (u64)seat &&
		 (cut = seat_cut(p, seat, claimed,
				 (tctx && tctx->waker_stays) ? tctx->wake_waker - 1 : 0,
				 sl, enq_flags)) == CUT_MADE) {
		how = SEAT_CUT;
		pcpu_qclock[cpu_slot((u32)seat)].cut_pid = p->pid;
		pcpu_qclock[cpu_slot((u32)seat)].cut_ns = now;
		if (tctx)
			tctx->cut_at = now;
	} else {
		scx_bpf_dsq_insert_vtime(p, dsq, sl, dl, enq_flags);
		if (cut == CUT_WAKER)
			how = SEAT_WAITS;
	}
	// how IS MADE OPAQUE HERE SO CLANG DOES NOT THREAD THE KICK TEST BACK INTO
	// THE THREE ARMS ABOVE AND COPY THE ARRIVAL INTO EACH. THE CLOCK READ THAT
	// STOOD HERE KEPT THEM APART; WITHOUT IT THE COPIES ADDED 8 TO
	// select_cpu's CYCLOMATIC COUNT AND 4 TO enqueue's ON montauk's STATIC LANE.
	asm volatile("" : "+r"(how));
	// THE ARRIVAL TAKES THE CALLER'S CLOCK WHERE A FRESH READ AFTER THE INSERT
	// STOOD. EVERY CALLER READS IT AFTER ITS PICK, SO THE STAMP MOVES ONLY BY
	// THE STRAIGHT-LINE WORK FROM THERE TO THE INSERT: THE KICK PRICE, THE
	// HAND-OFF TEST AND THE INSERT ITSELF. A READ TAKEN BEFORE A PICK WOULD
	// MOVE IT BY THE PICK'S OWN READS, ON EXACTLY THE LOADED SEATS WHOSE
	// CLOCKS THE STEAL AND THE SWEEP READ.
	// A CUT STANDS OFF THE SEAT's CLOCK. IT WAITS ON THE LOCAL DSQ AND NOT ON THE
	// SEAT's QUEUE, AND ITS DEPARTURE MICROSECONDS LATER WROTE THE CLOCK's LAST
	// SOJOURN AND PROGRESS, SO THE STEAL, ADMISSION, THE SWEEP AND THE TICK READ
	// A SEAT WITH WORK QUEUED AS YOUNG. IT STILL LEAVES WHATEVER QUEUE IT WAS
	// RECORDED ON, AS AN ARRIVAL DOES, BY AN ID NO QUEUE OWNS.
	qclock_arrive(tctx, how == SEAT_CUT ? (u64)-1 : dsq, now);
	if (how == SEAT_QUEUED && kick != KICK_NONE)
		scx_bpf_kick_cpu(seat, kick);
	// A WAKE LEFT BEHIND ITS OWN WAKER SENDS THE IDLE KICK WHATEVER THE CALLER
	// PRICED: A BUSY SEAT DROPS IT, AND A WAKER THAT BLOCKED BETWEEN THE READ OF
	// ITS SEAT AND THIS INSERT LEFT A CPU GOING IDLE, WHICH IT BRINGS BACK.
	else if (how == SEAT_WAITS)
		scx_bpf_kick_cpu(seat, SCX_KICK_IDLE);
	return how;
}

// WHAT seat_task ISSUED, FOR THE COUNTS: A CUT'S KICK IS THE PREEMPT WHATEVER
// THE CALLER PRICED, A WAKE LEFT BEHIND ITS WAKER SENT THE IDLE KICK, AND A
// QUEUED OR HANDED-OFF TASK THE CALLER'S OWN.
static __always_inline u64 kick_issued(enum seat_how how, u64 kick)
{
	if (how == SEAT_CUT)
		return SCX_KICK_PREEMPT;
	if (how == SEAT_WAITS)
		return SCX_KICK_IDLE;
	return kick;
}

// THE COMMON WAKE, SEATED LEAN. THE WALK CLAIMED AN IDLE target; WHEN ITS
// PER-CPU QUEUE IS EMPTY THE FULL PICK RETURNS IT (AN EMPTY QUEUE BEHIND AN
// IDLE RESIDENT WAITS ZERO) AND seat_direct HANDS IT OFF, SO THE SEAT PRICE
// AND TWO OF THE THREE CLOCK READS DECIDE NOTHING AND ARE LEFT OUT. WHAT THE FULL PATH WOULD HAVE WRITTEN IS WRITTEN HERE: THE
// PARTNER'S WARM STAMP, THE WAIT BASE, THE SEAT'S CLOCK. MEASURED FROM THE
// WAKER'S SIDE: THE FRAME'S TEN-WAKE FUTEX CALL READ 47.7 us AGAINST EEVDF'S
// 13.4 WITH EVERY WAKE PAYING THE FULL PATH, 4.9 us A WAKE AGAINST 1.65, OF
// WHICH select_cpu WAS 1.4. A QUEUE THAT IS NOT EMPTY TAKES THE FULL PATH.
static __always_inline u64 task_slice(const struct task_ctx *tctx,
				      const struct tuning_knobs *knobs);

static __always_inline bool seat_handoff_fast(struct task_struct *p,
					      struct task_ctx *tctx, s32 target,
					      const struct tuning_knobs *knobs)
{
	if ((u64)target >= nr_cpu_ids || scx_bpf_dsq_nr_queued((u64)target))
		return false;
	u64 now = bpf_ktime_get_ns();
	u64 sl = 1000000;
	if (tctx) {
		if (is_handoff_partner(tctx) && (u32)target < MAX_CPUS)
			pair_warm_ns[cpu_slot((u32)target)] = now;
		if (!tctx->wait_since)
			tctx->wait_since = now;
		sl = task_slice(tctx, knobs);
	}
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)target, sl, 0);
	// THE SEAT RECORDS ITS OWN HAND-OFF. qclock_arrive HERE WAS AN ATOMIC ON
	// THE SEAT'S CLOCK, ANOTHER CPU'S CACHE LINE, WHICH THAT CPU'S running()
	// THEN WROTE BACK: TWO LINE TRANSFERS A WAKE, AND montauk's LINE PROFILER
	// PUT 44 PERCENT OF select_cpu's OWN CYCLES ON THAT ARRIVAL. A HAND-OFF'S
	// ARRIVAL AND DEPARTURE CANCEL IN THE COUNTS, SO running() WRITES WHAT THE
	// DEPARTURE WOULD HAVE, THE PROGRESS AND THE SOJOURN, ON ITS OWN LINE. THE
	// SEAT READS NO WAIT FOR THE MICROSECONDS BETWEEN THE WAKE AND THE RUN
	// INSTEAD OF THOSE MICROSECONDS, BELOW EVERY BOUND THE PROGRAM COMPARES.
	if (tctx) {
		qclock_depart(tctx, now, false);
		tctx->handoff_seat = (u32)target + 1;
		tctx->woke_idle = 1;
	}
	return true;
}

// HOW SOON A WAKER MUST BE GONE FOR ITS WAKEE'S CUT TO BE A HAND-OFF AND NOT A
// SWITCH TAKEN FROM WORK IN PROGRESS: 25 us. IT MEASURES HOW FAST A THREAD
// BLOCKS, NOT HOW FAR APART CPUs ARE.
// IT IS WIDER THAN THE WAKE ITSELF: THE STAMP IS TAKEN AS THE WAKE IS ENQUEUED,
// AND THE REST OF THAT WAKE AND THE WAKER'S OWN WAY TO ITS BLOCK STAND BETWEEN
// THE STAMP AND THE RUN'S END. AT 2 us, WAKING AN IDLE CPU'S COST, A PAIR'S
// WAKER READ AS STAYING AND THE ROUND TRIP'S MEDIAN STOOD 2 TO 3 us OVER THE
// CUT'S ON 2 CPUs.
#define LEAVE_WINDOW_NS 25000ULL

// WHETHER THE TASK ISSUING A WAKE IS PRICED AS STAYING ON ITS CPU, BY THE TWO
// STAMPS THE TIGHT PATH READS OF IT: IT RUNS INSIDE ITS HABIT WITH MORE THAN
// THE LEAVE WINDOW OF IT LEFT, OR IT HAS NO HABIT YET. PAST ITS HABIT NOTHING
// SAYS IT STAYS. current IS THE WAKER, SO THE STAMPS ARE THIS CPU'S.
static __always_inline bool waker_staying(void)
{
	u32 slot = cpu_slot(bpf_get_smp_processor_id());
	u64 expect = run_expect_ns[slot];

	if (!expect)
		return true;
	u64 start = run_start_ns[slot];
	u64 now = bpf_ktime_get_ns();
	u64 ran = now > start ? now - start : 0;
	return ran < expect && expect - ran > LEAVE_WINDOW_NS;
}

// WHETHER p IS THE TASK THAT LAST WOKE THE TASK NOW WAKING IT: A PAIR TRADING
// THE CPU, EACH WAKE THE ANSWER TO THE LAST. ITS WAKER BLOCKS ON THE REPLY, SO
// THE CUT IS ITS HAND-OFF WHATEVER THE WAKER'S HABIT SAYS: A HABIT LEARNT ON
// LONGER RUNS LAGS A THREAD THAT HAS BEGUN TO TRADE MESSAGES BY SOME TWO DOZEN
// HOPS, AND WHERE A PAIR SETTLES IS DECIDED IN ITS FIRST FEW. READ FROM THE
// WAKER'S OWN PAIR LEDGER, WHICH NOTHING HERE WRITES.
static __always_inline bool wake_answers(const struct task_struct *p)
{
	const struct task_ctx *wc = lookup_task_ctx(bpf_get_current_task_btf());

	return wc && wc->last_waker_pid == p->pid;
}

// WHETHER THE WAKE ANSWERS A DEMONSTRATED PARTNER: p HAS WOKEN THE WAKER
// PAIR_OBS_MIN TIMES RUNNING, AS THE WAKEE'S OWN LEDGER NAMES ITS WAKER. TWO
// TASKS EACH THE OTHER'S ONLY WAKER TRADE ONE CPU: EACH WAKE IS A SYNCHRONOUS
// CALL WHOSE WAKER BLOCKS ON THE REPLY, WHICH A FUTEX OR EVENTFD WAKE CARRIES NO
// SYNC FLAG TO SAY. A SERVER ANSWERING MANY CALLERS IS NO PARTNER OF ANY ONE.
static __always_inline bool wake_answers_partner(const struct task_struct *p)
{
	const struct task_ctx *wc = lookup_task_ctx(bpf_get_current_task_btf());

	return wc && wc->last_waker_pid == p->pid && is_handoff_partner(wc);
}

// THE WARM STAY. RETURNS THE ANCHOR TO HOLD THE WAKEE ON WHILE WAITING THERE
// COSTS NO MORE THAN LEAVING, OR -1 WHEN THE CALLER SHOULD IDLE-SEEK. THE WAIT
// IS THE ANCHOR'S FULL WAIT, ITS QUEUE'S AND WHAT ITS RESIDENT HAS LEFT
// (seat_wait); LEAVING IS PRICED AS THE MOVE'S PRICE SAYS.
// THE CALLER MUST ROUTE A HELD WAKEE THROUGH A PREEMPT-KICKED PLACEMENT, NEVER
// select_cpu's IDLE FAST PATH -- SCX_KICK_IDLE ON A BUSY ANCHOR IS A NO-OP AND
// STRANDS THE WAKEE. select_cpu THEREFORE ONLY DEFERS HERE.
// EXCLUDES NON-WAKEUPS THAT ARE NOT HANDOFF PARTNERS, AND KTHREADS. THE ANCHOR
// MUST BE VALID AND IN THE WAKEE'S ALLOWED MASK.
// cost, WHERE GIVEN AND THE HOLD KEEPS THE TASK, TAKES WHAT HOLDING IT COSTS,
// WHICH A SYNC WAKE'S WAKER'S SEAT IS PRICED AGAINST; msg NAMES THAT WAKER'S
// CPU, WHOSE MESSAGE THE HOME PAYS THE REFILL OF.
static __always_inline s32 warm_seat_pick(struct task_struct *p,
					    struct task_ctx *tctx,
					    struct tuning_knobs *knobs,
					    bool is_wakeup, s32 msg, u64 *cost,
					    struct panda_stats *s)
{
	// ADMIT A WAKE, OR A REQUEUED HANDOFF PARTNER, TO THE WARM PER-CPU SEAT.
	// EVERYTHING ELSE STAYS ON BASELINE. BOTH CALLERS ASK ONLY AFTER THE IDLE
	// WALK FOUND NO IDLE CPU IN THE ANCHOR'S L3, SO THE HOLD NEVER STANDS
	// BETWEEN A WAKEE AND AN IDLE SEAT THE WALK CAN REACH, AND A SYNC WAKE'S
	// WALK PASSES ONE OVER ONLY FOR ITS WAKER'S SEAT, WHICH THE HOLD THEN HAS
	// TO COST LESS THAN.
	if (!tctx || (!is_wakeup && !is_handoff_partner(tctx)))
		return -1;
	if (!knobs)
		return -1;
	if (p->flags & PF_KTHREAD)
		return -1;
	// A FAN-OUT'S BRANCH IS NEVER HELD. THE CALLER'S CORE GOES TO ONE BRANCH AND
	// THE REST WAIT ON GRANTS, AND WITH EVERY TIER FANNING OUT A SCHEDULER WITHOUT
	// HANDOFFS LEADS (GROUPER, arXiv:2609.14123); THE WAKE PATH TAKES THE REST OF
	// THE ALLOWED SET ONCE THE PREFERRED CPUs HAVE NONE IDLE (AFFINITY TAILOR,
	// arXiv:2604.27915). HELD AT A BUSY HOME, EVERY LATER BRANCH WAITED BEHIND THE
	// HOLD ON ITS WAKER'S CPU: contended's TEN-WAKE FAN-OUT TOOK 52.1 us AT THE
	// MEDIAN AGAINST 47.7, AND EACH OF ITS HOPS 568 ns MORE.
	if (is_wakeup && tctx->fanout_wake)
		return -1;
	// THE CLOCK IS READ PAST THE THREE REFUSALS ABOVE, WHICH NEED NONE: A
	// FORK OR AN EXEC THAT IS NO PARTNER, AND EVERY PLAIN REQUEUE PAST TIER 1,
	// LEAVES BEFORE IT.
	u64 now = bpf_ktime_get_ns();
	// A WAKEUP AND A REQUEUE WANT DIFFERENT ANCHORS.
	// A WAKE THAT MAY CUT HAS NO SEAT AND TAKES ONE AT ONCE, SO IT ANCHORS ON THE
	// PINNED home_cpu -- A PULL TOWARD A FIXED POINT IS SELF-LIMITING, BECAUSE
	// ONCE THE TASK IS HOME NO FURTHER PULL FIRES. last_cpu IS REWRITTEN EVERY
	// stopping() AND HAS NO RESTORING FORCE AT ALL.
	// A REQUEUE ALREADY HAS A SEAT. IT WAS PASSED OVER, NOT DISPLACED, SO SENDING
	// IT TO WHICHEVER CPU IT FIRST RAN ON IS PURE ADDED MOVEMENT. IT ANCHORS ON
	// last_cpu. SO DOES A WAKE THAT MAY NOT CUT: IT WAITS IN ORDER WHEREVER IT
	// IS SEATED, AND THE WAIT IT FACES WHERE IT IS, WHERE ITS LINE IS, IS ITS
	// LAST CPU's.
	// EITHER ARM FALLS BACK TO THE OTHER FIELD WHEN ITS OWN IS UNSET OR
	// NAMES A CPU THAT HAS GONE OFFLINE.
	bool cuts = is_wakeup && wake_cuts(tctx);
	s32 lc = cuts ? tctx->home_cpu : tctx->last_cpu;
	if (!seat_ok(lc))
		lc = cuts ? tctx->last_cpu : tctx->home_cpu;
	if (!seat_ok(lc))
		return -1;
	if (!bpf_cpumask_test_cpu(lc, p->cpus_ptr))
		return -1;
	// THE HOME'S FULL WAIT: ITS QUEUE'S WAIT PLUS ITS RESIDENT'S REMAINING
	// SLICE. A HOME WHOSE RESIDENT KEEPS RUNNING -- A WAKER THAT DOES NOT BLOCK
	// -- IS NOT A FREE SEAT, HOWEVER EMPTY ITS QUEUE. A HOME THAT IS NOT WHERE
	// THE TASK LAST RAN ADDS THE REFILL OF THAT MOVE.
	u64 refill = move_price(lc, move_class(tctx->last_cpu, lc));
	// THE STAY, PRICED BY WHAT LEAVING COSTS: THE WAIT ELSEWHERE AND THE REFILL
	// OF A MOVE TO THE OTHER L3, THE FARTHEST THE RELEASE GOES, READ AT THE
	// HOME, WHOSE LINE THE WAIT ALREADY BROUGHT. THE WALK PRICES EVERY IDLE CPU
	// IN ITS REACH AGAINST THIS HOLD, SO A WAKE THAT MAY CUT LEAVES FOR A BUSY
	// SEAT, WHICH SERVES ITS WAITERS WITHIN THE LIVE TARGET; ONE THAT MAY NOT
	// CUT LEAVES ONLY FOR AN IDLE CPU THE WALK DID NOT REACH, WHICH COSTS ITS
	// WAKE. PRICED AS AN IDLE CPU, THE CUTTING WAKE LEFT A HOME BESIDE HOGS IT
	// WOULD HAVE TAKEN AT ONCE FOR A BUSY PEER'S SEAT, AND helicoprion's LOADED
	// ROUND TRIPS FELL FROM 285K A SECOND TO 203K. A HOME WHOSE WAIT IS NO MORE
	// THAN LEAVING'S KEEPS ITS WAKEE: LOCALITY AHEAD OF SPREADING (AFFINITY
	// TAILOR, arXiv:2604.27915), AND WORK KEPT ON THE CORE IT HOLDS AHEAD OF AN
	// IDLE CORE WOKEN FOR IT (IDLE CYCLES ARE NOT WASTED CYCLES,
	// arXiv:2607.16408). THE STEAL RELEASES A HELD TASK BY THE SAME PRICES: A
	// THIEF TAKES A HEAD THAT HAS WAITED THE REFILL OF ITS OWN CLASS.
	u64 elsewhere = (is_wakeup && !cuts) ? wake_price(lc) : codel_target_ns;
	u64 leave = elsewhere + move_price(lc, MOVE_FAR);
	// THE HOME'S QUEUE IS READ BEFORE ITS RESIDENT. A QUEUE WHOSE WAIT ALONE
	// COSTS MORE THAN LEAVING RELEASES THE WAKEE WHATEVER THE RESIDENT HAS
	// LEFT, AND THE RESIDENT IS ONE REMOTE task_struct AND TWO REMOTE HABIT
	// SLOTS. READ ON EVERY WAKE, A WAKE THAT MAY NOT CUT PRICED ITS HOME TWICE,
	// HERE AND IN enqueue, AND UNDER fork-thread's SATURATION RELEASED IT EVERY
	// TIME: 7.6M RESIDENTS READ AN ITERATION AGAINST 5.3M.
	u64 qwait = queue_wait(&pcpu_qclock[cpu_slot((u32)lc)], now);
	if (qwait + refill > leave)
		return -1;        // the queue alone costs more than leaving
	u64 wait = qwait + seat_left(lc, p, now, s);
	if (wait + refill > leave)
		return -1;        // waiting costs more than leaving: idle-seek
	// WHAT THE HOLD COSTS. AN IDLE HOME COSTS ITS WAKE. A WAKE THAT MAY CUT
	// TAKES A BUSY HOME AT ONCE: IT PAYS THE KICK, PRICED AS THE HOME'S WAKE,
	// AND THE RESIDENT IT TAKES THE HOME FROM WAITS OUT THE WAKEE'S RUN, ITS
	// HABIT. ONE THAT MAY NOT CUT WAITS THE HOME'S WAIT. EACH PAYS THE REFILL OF
	// THE MOVE TO THE HOME, AND OF THE MESSAGE WHERE msg NAMES ONE.
	if (cost) {
		u64 c = refill;
		if (msg >= 0)
			c += move_price(lc, move_class(msg, lc));
		if (!wait)
			c += wake_price(lc);
		else if (cuts)
			c += wake_price(lc) + tctx->avg_run_ns;
		else
			c += wait;
		*cost = c;
	}
	return lc;                // no dearer than leaving: stay warm
}

// THE PAIR-WARM STAMP'S CEILING: TWICE THE LIVE TARGET, READ LIVE OFF THE
// OSCILLATOR. A PARTNER'S SEAT IS STAMPED ONLY WHILE STEP 0 CAN STILL PLAUSIBLY
// REACH THE PARTNER; PAST THIS THE STEAL PRICES ITS HEAD LIKE ANY OTHER.
static __always_inline u64 keep_own_bound_ns(void)
{
	return codel_target_ns << 1;
}


// STATIC SCAN CEILING FOR THE FAN-OUT SEAT'S WALK. IT ENDS AT THE FIRST PEER
// PAST ITS SOURCE'S L3, AND 32 COVERS EVERY REALISTIC L3 -- NO FAN-OUT WAKE
// WANTS THE 33RD-NEAREST SEAT. THE STEAL-SIDE WALK KEEPS THE FULL 128.
#define PCPU_SEAT_SCAN_MAX 32

// A SEAT A FAN-OUT WAKE MAY TAKE: ITS RESIDENT HAS HAD ITS FIRST TARGET, WHICH
// THE CLOCK PROMISES ANY TASK BEFORE IT IS JUDGED (resident_owed), AND NOTHING
// WAITS ON ITS PER-CPU DSQ OR ITS LOCAL DSQ. THE RESIDENT IS A sched_ext TASK
// THAT IS NEITHER THE TASK BEING SEATED NOR ITS WAKER.
// TWO KINDS, BY THE RESIDENT'S OWN HISTORY AND NOT A CLASS. ONE THAT HAS NOT
// SLEPT FOR THE STARVATION BOUND, lag_cap_ns, STAYS RUNNABLE WHATEVER IS
// TAKEN FROM IT: SEAT_UNSLEPT. ONE THAT BLOCKS OF ITS OWN ACCORD, A FRAME'S
// RENDER STAGE 1.8 ms LONG, IS SEAT_SPENT, AND THE WALK TAKES FROM IT ONLY
// WHERE NO RESIDENT OF THE DOMAIN IS UNSLEPT: BESIDE RESIDENTS THAT NEVER
// YIELD, A TASK CUT MID-STAGE WAITS ON ITS LANE FOR A CPU THAT DOES NOT COME
// FREE. *unslept IS SET FOR SUCH A RESIDENT WHETHER OR NOT ITS SEAT MAY BE
// TAKEN NOW, AND FOR A SEAT ONE RAN ON INSIDE THE LAST BOUND: TAKEN FROM, IT
// IS ON A LANE AND NOT ON ANY CPU.
// MEASURED ON FRAME AT EIGHT ROUNDS. TAKING FROM ANY SPENT RESIDENT, CONTENDED'S
// 1% LOW READ 315 WHERE THIS READS 336, RENDER SENT TO ITS LANE THREE TIMES AS
// OFTEN. TAKING FROM THE UNSLEPT ALONE, HEAVY READ 420 FPS WHERE THIS READS 424.
// ASKING ONLY WHO IS ON A CPU THIS INSTANT LOSES THE UNSLEPT MID-BURST, EACH
// JUST TAKEN FROM, AND CONTENDED'S 1% LOW READ 319.
enum seat_take { SEAT_KEPT = 0, SEAT_SPENT = 1, SEAT_UNSLEPT = 2 };

static __always_inline enum seat_take seat_spent(s32 cpu,
						 const struct task_struct *p,
						 u32 waker_pid, u64 now,
						 bool *unslept)
{
	if (!seat_ok(cpu) || !bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		return SEAT_KEPT;
	u32 slot = cpu_slot((u32)cpu);
	u64 ran = unslept_ran_ns[slot];
	if (ran && ran <= now && now - ran < lag_cap_ns)
		*unslept = true;
	struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (!curr || curr == p || (curr->flags & PF_IDLE) ||
	    !(curr->scx.flags & SCX_TASK_QUEUED))
		return SEAT_KEPT;
	u64 awake = run_awake_ns[slot];
	bool never = awake && awake <= now && now - awake >= lag_cap_ns;
	if (never)
		*unslept = true;
	if ((u32)curr->pid == waker_pid)
		return SEAT_KEPT;
	u64 start = run_start_ns[slot];
	if (start > now || now - start < codel_target_ns)
		return SEAT_KEPT;
	if (scx_bpf_dsq_nr_queued((u64)cpu) ||
	    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu))
		return SEAT_KEPT;
	return never ? SEAT_UNSLEPT : SEAT_SPENT;
}

// THE FAN-OUT SEAT'S WALK, ITS STATE CARRIED ACROSS bpf_loop() ITERATIONS.
// taken IS THE UNSLEPT RESIDENT'S SEAT THAT ENDS THE WALK, sleeper THE NEAREST
// SPENT ONE'S, unslept WHAT seat_spent REPORTS OF THE DOMAIN.
struct spent_scan_ctx {
	const struct task_struct *p;
	u64 now;
	u32 base;
	u32 dom;
	u32 waker_pid;
	s32 sleeper;
	s32 taken;
	bool unslept;
};

// ONE CANDIDATE OF THE FAN-OUT SEAT'S WALK. RETURN 1 STOPS THE WALK, RETURN 0
// ADVANCES IT.
static int spent_scan_step(u32 i, void *ctx_)
{
	struct spent_scan_ctx *c = ctx_;
	u32 key = c->base + i;
	u32 *val = bpf_map_lookup_elem(&affinity_rank, &key);
	if (!val || *val == (u32)-1)
		return 1;
	s32 peer = (s32)*val;
	if (!seat_ok(peer))
		return 0;
	if (cpu_domain_of(peer) != c->dom)
		return 1;
	enum seat_take k = seat_spent(peer, c->p, c->waker_pid, c->now, &c->unslept);
	if (k == SEAT_UNSLEPT) {
		c->taken = peer;
		return 1;
	}
	if (k == SEAT_SPENT && c->sleeper < 0)
		c->sleeper = peer;
	return 0;
}

// THE SEAT TO TAKE IN near'S L3: near ITSELF, THEN ITS PEERS IN RANK ORDER TO
// THE L3's EDGE. THE NEAREST UNSLEPT RESIDENT'S; WHERE THE L3 HOLDS NONE AT
// ALL, THE NEAREST SPENT ONE'S; ELSE -1.
static __always_inline s32 spent_seat(const struct task_struct *p, s32 near,
				      u32 waker_pid, u64 now)
{
	if (near < 0 || (u32)near >= nr_cpu_ids)
		return -1;
	bool unslept = false;
	enum seat_take k = seat_spent(near, p, waker_pid, now, &unslept);
	if (k == SEAT_UNSLEPT)
		return near;
	struct spent_scan_ctx sc = {
		.p = p, .now = now,
		.base = (u32)near * MAX_AFFINITY_CANDIDATES,
		.dom = cpu_domain_of(near),
		.waker_pid = waker_pid,
		.sleeper = k == SEAT_SPENT ? near : -1,
		.taken = -1, .unslept = unslept,
	};
	bpf_loop(PCPU_SEAT_SCAN_MAX, spent_scan_step, &sc, 0);
	if (sc.taken >= 0)
		return sc.taken;
	return sc.unslept ? -1 : sc.sleeper;
}

// A CPU THE TASK MAY RUN ON: near WHEN IT IS ONLINE AND THE TASK'S MASK ALLOWS
// IT, ELSE ONE PICKED FROM THE MASK ON near's NODE, AN IDLE ONE FIRST. A USER
// DSQ ADMITS ANY TASK, BUT ONLY A CPU THE TASK MAY RUN ON CAN MOVE IT TO LOCAL,
// SO A TASK QUEUED ON A CPU OUTSIDE ITS MASK WAITS FOR A STEAL THAT NEED NOT
// COME. THE KERNEL'S PICK DRAWS FROM THE MASK, WHICH KEEPS ITS OFFLINE CPUs, SO
// A PICK THAT IS OFFLINE, AND AN EMPTY MASK, WHICH A RUNNABLE TASK CANNOT HAVE,
// FALL BACK TO THE TASK'S OWN CPU.
static __always_inline s32 allowed_seat(const struct task_struct *p, s32 near)
{
	if (seat_ok(near) && bpf_cpumask_test_cpu(near, p->cpus_ptr))
		return near;
	s32 node = (u64)near < nr_cpu_ids ? __COMPAT_scx_bpf_cpu_node(near) : 0;
	if (node < 0 || (u32)node >= nr_nodes)
		node = 0;
	s32 cpu = __COMPAT_scx_bpf_pick_any_cpu_node(p->cpus_ptr, node, 0);
	return seat_ok(cpu) ? cpu : scx_bpf_task_cpu(p);
}

// THE PER-CPU DSQ FOR A WAKE OR A PARTNER: src_cpu's OWN, WHATEVER ITS WAIT, SO
// THE WAKEE STAYS WHERE ITS CACHE IS. dispatch's STEP 0 DRAINS IT, AND THE
// STEAL MOVES ITS HEAD ONCE THAT HEAD HAS WAITED ITS MOVE'S REFILL, TO A CPU
// ABOUT TO IDLE FIRST: LOCALITY AHEAD OF SPREADING (AFFINITY TAILOR,
// arXiv:2604.27915). NO WAKEE IS SEATED ON A BUSY PEER FOR A SHORTER WAIT
// THERE. BETWEEN TWO BUSY CPUs THE MOVE SAVES THE MOVER ITS WAIT, COSTS THE
// PEER'S WAITERS THE MOVER'S RUN AND GAINS THE BOX NO WORK, AND THE WAIT IT IS
// PRICED BY IS A FORECAST: THE AGE OF THE PEER QUEUE'S HEAD AND WHAT ITS
// RESIDENT HAS LEFT, NOT THE WORK QUEUED AHEAD OF AN ARRIVAL. SEATED ON SUCH A
// PEER, fork-thread's WAKEES WAITED THERE 579 us AT THE MEDIAN AND 4.1 ms AT
// p75, AND THOSE SEATS MADE TWO THIRDS OF THE 151K MOVES BETWEEN A WAKE AND ITS
// RUN, WHERE EEVDF MOVED 26K RUNNABLE TASKS IN ALL. A src_cpu OUTSIDE allowed
// (cpus_ptr CHANGED MID-FLIGHT) OR OFFLINE SEATS ON AN ONLINE CPU OF THE MASK
// INSTEAD (allowed_seat), SO NOTHING WAITS ON A QUEUE ITS TASK MAY NOT LEAVE
// FROM OR NO CPU SERVES.
// *out_cpu RECEIVES THE CPU SCX SHOULD WAKE, THE PER-CPU DSQ OWNER WE LANDED IN.
// now IS THE CALLER'S CLOCK. THE TIGHT SEAT AND select_cpu's WARM SEAT PASS
// THE READ THAT STAMPED THE WAIT BASE ONE STORE EARLIER; THE OTHER CALLERS
// READ IT AT THE CALL.
static __always_inline u64 pick_pcpu_dsq(const struct task_struct *p,
					 s32 src_cpu,
					 const struct cpumask *allowed,
					 bool keep_own,
					 bool resident_leaving,
					 u64 now,
					 s32 *out_cpu,
					 bool *warm,
					 struct panda_stats *s)
{
	*warm = false;
	if (!seat_ok(src_cpu) ||
	    (allowed && !bpf_cpumask_test_cpu(src_cpu, allowed))) {
		s32 any = allowed_seat(p, src_cpu);
		*out_cpu = any;
		return (u64)any;
	}

	// PAIR-WARM MARKER: *warm REPORTS A HANDOFF PARTNER KEPT ON ITS OWN WARM
	// CORE WHILE THE SEAT'S FULL WAIT IS UNDER THE CEILING: ITS QUEUE'S WAIT
	// PLUS ITS RESIDENT'S REMAINING SLICE, ON THE ONE CLOCK. resident_leaving
	// DROPS THE RESIDENT WHEN IT IS A SYNC WAKER ABOUT TO BLOCK, WHOSE
	// REMAINING SLICE IS NOT A WAIT. ONLY A PARTNER READS THE WAIT. THE CALLER
	// STAMPS THE MARK ONCE THE SEAT IS TAKEN AND NOT CUT: STAMPED HERE, A
	// PARTNER THAT THEN CUT LEFT IT ON A SEAT IT WAS NOT QUEUED ON.
	if (keep_own && (u32)src_cpu < MAX_CPUS) {
		u64 src_wait = resident_leaving
			? queue_wait(&pcpu_qclock[cpu_slot((u32)src_cpu)], now)
			: seat_wait(src_cpu, p, now, s);
		*warm = src_wait < keep_own_bound_ns();
	}

	*out_cpu = src_cpu;
	return (u64)src_cpu;
}

// NO ARM FUNCTION: THE PER-CPU WAITING SIGNAL IS pcpu_qclock[cpu_slot(cpu)], WRITTEN AT
// INSERT AND AT DEPARTURE; tick() READS IT THROUGH queue_wait().

// TAU-SCALED TIMING CONSTANT DERIVATION.
//   tau_ns * k_q16 / 65536. WHEN tau_ns IS 0 CALLERS SKIP THIS AND
//   THE INIT FALLBACK CONSTANTS REMAIN IN EFFECT. NO DIV, NO FLOAT --
//   VERIFIER-CLEAN. THE MULTIPLY CANNOT OVERFLOW u64 FOR ANY SANE
//   (tau, k_i) PAIR. WORST CASE: tau=40e6 (TAU_CEIL_NS) * K_BATCH_CAP_Q16
//   (98304) = 3.9e12, COMFORTABLY INSIDE u64 (max ~1.8e19).
static __always_inline u64 scale_tau(u64 tau_ns, u64 k_q16)
{
	return (tau_ns * k_q16) >> K_Q16_SHIFT;
}

// TAU-SCALING RE-DERIVATION.
//   THE LOADER WRITES topo BEFORE IT ATTACHES AND AGAIN ON HOTPLUG, ITS
//   GENERATION LAST. init() AND EVERY TICK CALL THIS; ON A GENERATION NOT YET
//   APPLIED, EVERY STATIC topo FEEDS IS RE-DERIVED VIA scale_tau() AND CLAMPED
//   TO ITS SAFETY RAIL. THE KEY IS THE GENERATION AND NOT tau: A HOTPLUG THAT
//   LEAVES tau WHERE IT WAS STILL MOVES codel_eq_ns.
static __always_inline void apply_tau_scaling(void)
{
	// THE GENERATION IS READ BEFORE THE FIELDS AND THE LOADER WRITES IT AFTER
	// THEM, SO A GENERATION SEEN HERE HAS ITS FIELDS BEHIND IT. FIELDS CAUGHT
	// MID-WRITE BELONG TO A GENERATION NOT YET PUBLISHED, AND THE TICK AFTER IT
	// IS PUBLISHED DERIVES AGAIN. THE CAS LETS ONE CPU DERIVE A GENERATION AND
	// THE REST RETURN ON ONE COMPARE.
	// THE APPLIED GENERATION IS READ WITH A PLAIN LOAD FIRST: EVERY CPU's EVERY
	// TICK ASKS, AND A LOCKED ADD OF ZERO TOOK ITS LINE EXCLUSIVE EACH TIME TO
	// ANSWER THAT NOTHING CHANGED. THE LOCKED READ STAYS FOR A GENERATION NOT
	// YET APPLIED, WHERE IT ORDERS THE FIELDS' READS AFTER THE GENERATION'S.
	u64 generation = topo.generation;
	if (READ_ONCE(last_topo_generation) == generation)
		return;
	u64 snap = __sync_fetch_and_add(&last_topo_generation, 0);
	if (generation == snap)
		return;
	u64 tau_ns = topo.tau_ns;
	u64 codel_eq_ns = topo.codel_eq_ns;
	if (tau_ns == 0)
		return;
	if (!__sync_bool_compare_and_swap(&last_topo_generation, snap, generation))
		return;

	// DERIVE EACH TIMING CONSTANT VIA k_i * tau, THEN CLAMP AS A
	// SAFETY RAIL (KILL SWITCH IF A k_i IS MISCALIBRATED).
	u64 v;

	v = scale_tau(tau_ns, K_CODEL_FLOOR);
	if (v < CODEL_FLOOR_MIN_NS) v = CODEL_FLOOR_MIN_NS;
	if (v > 800000ULL) v = 800000ULL;
	codel_target_floor_ns = v;

	v = scale_tau(tau_ns, K_CODEL_MAX);
	// NO FIXED FLOOR: A FIXED 1ms FLOOR PINS codel_target_max AT 12C
	// (0.05*13.3ms = 665us -> 1ms) AND 8C, OVERRIDING THE tau-DERIVED VALUE.
	// THE CEILING IS FLOORED INSTEAD AT THE OSCILLATOR'S OWN FLOOR TIMES THE
	// WINDOW'S RATIO, K_CODEL_MAX OVER K_CODEL_FLOOR, SO THE WINDOW KEEPS ITS
	// SHAPE WHERE THE FLOOR'S RAIL BINDS. tau FALLS AS ABOUT 160ms OVER THE CPU
	// COUNT ON A SYMMETRIC MULTI-L3 PART: AT 64 THREADS IN EIGHT L3s IT IS
	// 2.5ms, THE FLOOR IS ITS 200us RAIL AND 0.05 tau IS 125us. LIFTED ONLY TO
	// THE FLOOR, THE CEILING, THE FLOOR AND THE EQUILIBRIUM WERE ONE NUMBER
	// THERE AND THE OSCILLATOR COULD NOT MOVE; AT 16 CPUs IN TWO L3s THE WINDOW
	// WAS 200 TO 500us WITH THE EQUILIBRIUM CLAMPED ONTO ITS FLOOR. WHERE THE
	// RAIL DOES NOT BIND THE RATIO OF THE FLOOR IS 0.05 tau TO THE ROUNDING AND
	// NEVER ABOVE IT, SO NOTHING MOVES: 233 TO 667us AT 12C.
	{
		u64 shaped = codel_target_floor_ns * K_CODEL_MAX / K_CODEL_FLOOR;
		if (v < shaped) v = shaped;
	}
	if (v > 8000000ULL) v = 8000000ULL;           // CEILING 8MS (stall-blind guard)
	codel_target_max_ns = v;

	// SPECTRAL-GAP CODEL EQUILIBRIUM. THE LOADER SETS IT AS A POSITION INSIDE
	// THIS WINDOW, THE FLOOR'S RAIL INCLUDED (topology.rs codel_window), SO THE
	// TWO CLAMPS BELOW ARE A GUARD AND NOT THE SOURCE OF THE VALUE. ZERO MEANS
	// THE LOADER HAS NOT YET WRITTEN -- KEEP THE FALLBACK.
	if (codel_eq_ns > 0) {
		u64 eq = codel_eq_ns;
		if (eq < codel_target_floor_ns) eq = codel_target_floor_ns;
		if (eq > codel_target_max_ns)   eq = codel_target_max_ns;
		codel_seed_ns = eq;
	}

	// NO RE-SEED HERE. EVERY BOUND, AND THE RESCUE TEST THAT DRIVES THE
	// OSCILLATOR, READS codel_target_ns DIRECTLY -- THE
	// LIVE TARGET THE OSCILLATOR MAINTAINS AROUND codel_seed_ns. ONE
	// THRESHOLD, ONE WRITER (THE CPU-0 TICK). A SEPARATE RESCUE MIRROR
	// WOULD MAKE THIS FUNCTION A SECOND WRITER, RE-SEEDING THE TARGET TO
	// EQUILIBRIUM ON EVERY tau CHANGE (BOOT, HOTPLUG) AND SNAPPING IT OFF
	// THE LIVE TARGET FOR UP TO A FULL TICK WHENEVER THE OSCILLATOR HAS
	// DRIVEN THE TARGET AWAY -- DO NOT ADD ONE.

	// OSCILLATOR DYNAMICS: DERIVED FROM tau SO THE CONTROLLER RUNS ON THE
	// SAME TIME CONSTANT AS ITS TARGET RANGE. DIRECT-DIVIDE (NOT Q16)
	// BECAUSE pull_scale (1-4) AND damping_shift (1-5) ARE SMALL INTEGERS.
	// AT THE 12C REFERENCE (tau=13.3MS) THIS PRODUCES pull=1, damp=1. tau IS
	// LARGEST AT LOW CORE COUNT, SO 2C SITS AT THE OTHER END, pull=4, damp=5.
	u32 pull = (u32)(tau_ns / K_OSC_PULL_THRESH_NS);
	if (pull < 1) pull = 1;
	if (pull > 4) pull = 4;
	oscillator_pull_scale = pull;

	u32 damp = (u32)(tau_ns / K_OSC_DAMP_THRESH_NS);
	if (damp < 1) damp = 1;
	if (damp > 5) damp = 5;
	oscillator_damping_shift = damp;

	// SPRING SHIFT (ω₀² TERM). PRIOR VALUE 2*damp+2 IMPLEMENTED CRITICAL
	// DAMPING (γ = ω₀, ζ = 1.0). 2*damp+1 SHIFTS TO ζ = 2^(-1/2) ≈ 0.707,
	// THE BUTTERWORTH-OPTIMAL DAMPING POINT -- FLAT PASSBAND, MINIMIZES
	// SETTLING TIME + INTEGRATED ABSOLUTE ERROR TRADE-OFF, AND PRODUCES
	// ~4.3% STEP-RESPONSE OVERSHOOT PER ADAPTATION (vs 0% AT ζ = 1.0).
	// THE SMALL OVERSHOOT IS THE EXPLORATION TERM SONTAG'S LOG-RATE
	// CONVEXITY RESULT NAMES AS NECESSARY TO KEEP THE CONTROLLER'S
	// OPERATING POINT ON THE CONVEX SIDE OF ITS RESPONSE CURVE -- THE
	// OSCILLATOR PROBES THE CONVEX-RESPONSE BOUNDARY ON EACH IMPULSE
	// INSTEAD OF PARKING SAFELY INSIDE IT. DERIVED VALUES: damp=1 -> shift=3
	// (12C, FAST RESTORE), damp=5 -> shift=11 (2C, GENTLE RESTORE).
	oscillator_spring_shift = 2 * damp + 1;

	// velocity_cap PRESERVES COUPLING TO pull_scale.
	oscillator_velocity_cap = (s64)((u64)OSC_VELOCITY_CAP_PER_PULL * (u64)pull);

	// STARVATION BOUND, AND seat_spent's TEST OF A RESIDENT THAT DOES NOT SLEEP:
	// lag_cap_ns = K_LAG_CAP * tau
	// (1.0 * tau, 13.3MS AT THE 12C REFERENCE), CLAMPED [8MS, 80MS].
	v = scale_tau(tau_ns, K_LAG_CAP);
	if (v < 8000000ULL)  v = 8000000ULL;
	if (v > 80000000ULL) v = 80000000ULL;
	lag_cap_ns = v;

	// THE WINDOWS: AS MANY AS KEEP A SEAT OUT OF ALL OF THEM NO LONGER THAN
	// lag_cap_ns, AND THE SEATS FROM ONE WINDOW'S START TO THE NEXT'S. SEE
	// sweep_win_count.
	{
		u32 n = nr_cpu_ids;
		u32 gap = (u32)(lag_cap_ns >> 20);
		u32 w = (n + BOUND_SWEEP_BUDGET + gap - 1) / (BOUND_SWEEP_BUDGET + gap);
		if (w < 1) w = 1;
		sweep_win_stride = w > 1 ? (n + w - 1) / w : 0;
		sweep_win_count = w;
		w = (n + TICK_SCAN_BUDGET + gap - 1) / (TICK_SCAN_BUDGET + gap);
		if (w < 1) w = 1;
		scan_win_stride = w > 1 ? (n + w - 1) / w : 0;
		scan_win_count = w;
	}

	// THE BASE KNOB SET IS TOPOLOGY. slice: THE BASE OR 0.15 tau, WHICHEVER IS
	// SHORTER, tau's TERM CLAMPED [0.5ms, 8ms]. batch: THE BASE OR 1.5 tau,
	// CLAMPED [10ms, 80ms]. codel_thresh: 0.15 tau CLAMPED [2ms, 6ms]. AT THE 12C
	// REFERENCE (tau 13.3ms): 1ms, 20ms, 2ms.
	v = scale_tau(tau_ns, K_SLICE_CAP_Q16);
	if (v < 500000ULL)  v = 500000ULL;
	if (v > 8000000ULL) v = 8000000ULL;
	knobs_g.slice_ns = v < SLICE_BASE_NS ? v : SLICE_BASE_NS;

	v = scale_tau(tau_ns, K_BATCH_CAP_Q16);
	if (v < 10000000ULL) v = 10000000ULL;
	if (v > 80000000ULL) v = 80000000ULL;
	knobs_g.batch_slice_ns = v < BATCH_BASE_NS ? v : BATCH_BASE_NS;

	v = scale_tau(tau_ns, K_SOJOURN_Q16);
	if (v < 2000000ULL) v = 2000000ULL;
	if (v > 6000000ULL) v = 6000000ULL;
	knobs_g.codel_thresh_ns = v;
}

// PREEMPT cpu's RESIDENT FOR THE WORK WAITING ON cpu's OWN QUEUE, WHEN THE
// SEAT'S JUDGE SAYS THE WAIT HAS REACHED bound. UNPACED AT EVERY SITE: THE TICK
// FIRES AT MOST ONCE PER HZ PER CPU, AND THE SWEEP, WHICH RUNS ON EVERY
// DISPATCH, ASKS ONLY AT lag_cap_ns. A WAIT IS 0 ON AN EMPTY QUEUE, SO AN EMPTY SEAT IS
// NEVER KICKED. RETURNS TRUE IFF IT KICKED.
static bool pcpu_kick_owed(u32 cpu, u64 wait, u64 bound, u64 now)
{
	if (cpu >= MAX_CPUS)
		return false;
	if (!queue_act(&pcpu_qclock[cpu_slot(cpu)], wait, bound, 0, now))
		return false;
	scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
	return true;
}

// THE RUN HABIT'S BUCKET: floor(log2(avg_run_ns / 1us)), CAPPED AT THE LAST
// BUCKET. 0 IS UNDER 2us, 15 IS 32ms AND OVER. A BOUNDED UNROLLED COMPARE
// CHAIN, SINCE BPF HAS NO COUNT-LEADING-ZEROS.
static __always_inline u32 ewma_bucket(u64 avg_ns)
{
	u64 us = avg_ns / 1000;
	u32 b = 0;
	#pragma unroll
	for (u32 i = 1; i < EWMA_HIST_BUCKETS; i++) {
		if (us >> i)
			b = i;
	}
	return b;
}

// EFFECTIVE WEIGHT: NICE WEIGHT TIMES A TWO-LEVEL MULTIPLIER READ FROM
// PF_WQ_WORKER. UNITS OF 128, SO THE SHIFT DIVIDES.
static __always_inline u64 effective_weight(const struct task_struct *p)
{
	u64 weight = p->scx.weight;
	u64 behavioral;

	behavioral = (p->flags & PF_WQ_WORKER) ? WEIGHT_INTERACTIVE
					       : WEIGHT_BATCH;

	return weight * behavioral >> 7;
}

// SCHEDULING HELPERS

// SOJOURN SELECTOR, NO VIRTUAL TIME. THE DSQ SORT KEY IS THE WAIT BASE, SO THE
// QUEUE ORDERS OLDEST-FIRST -- AT ANY FIXED DISPATCH INSTANT THE SMALLEST KEY IS
// THE LONGEST-WAITING TASK. SEE task_deadline().

// THE PAIR LEDGER: ONE CONSECUTIVE-WAKE COUNT KEYED ON THE WAKER'S PID, AND
// NOTHING ELSE. A REPEAT FROM THE SAME WAKER ADVANCES IT, ANYONE ELSE RESETS IT.
// SATURATING, SO A LONG-LIVED PAIR CANNOT BANK UNBOUNDED CREDIT.
// KEYED ON A PID RATHER THAN A CPU BIT BECAUSE A PID DOES NOT CHANGE WHEN ITS
// OWNER MIGRATES, SO THE COUNT IS NOT DEGRADED BY THE MIGRATIONS IT EXISTS TO
// DETECT. A LEDGER OF WHAT HAPPENED, THE SAME SHAPE AS standing_runs.
// is_handoff_partner IS ITS ONLY CONSUMER.
static __always_inline void update_pair_ledger(struct task_ctx *tctx,
					       s32 waker_pid)
{
	if (waker_pid > 0) {
		if (tctx->last_waker_pid == waker_pid) {
			if (tctx->same_waker_runs < PAIR_OBS_CAP)
				tctx->same_waker_runs += 1;
		} else {
			tctx->last_waker_pid = waker_pid;
			tctx->same_waker_runs = 0;
		}
	}

}

// THE SORT KEY IS THE WAIT BASE AND NOTHING ELSE -- A BARE ARRIVAL STAMP, NO
// WARP, NO SERVICE CREDIT.
// wait_since IS STAMPED ONCE ON THE FIRST INSERT AFTER A RUN, PRESERVED ACROSS
// REQUEUES, AND CLEARED IN running() AND quiescent(). A TASK PASSED OVER N TIMES
// KEEPS ITS ORIGINAL CLAIM, SO THE QUEUE IS OLDEST-FIRST AND A STARVING TASK
// RISES ON ITS OWN AS THE CLOCK MOVES UNDER A STATIONARY BASE.
// THE LATENCY BOUND IS ADMISSION'S, NOT THE ORDERING'S. A SEAT ADMITS ONLY WHILE
// ITS BACKLOG IS UNDER ONE LIVE TARGET, SO THE WAIT A TASK INHERITS ON ARRIVAL
// IS BOUNDED BY ONE TARGET PLUS THE SINGLE DEMAND THAT MAY OVERSHOOT IT. THE
// ORDERING DOES NOT HAVE TO ENFORCE WHAT ADMISSION ALREADY BOUNDS, AND A
// REORDERING CANNOT CHANGE HOW MUCH WORK A WORK-CONSERVING QUEUE COMPLETES.
// THE CALLER READS THE CLOCK AND PASSES IT, SO THE ONE READ THAT STAMPS
// THE WAIT BASE ALSO STAMPS THE ARRIVAL WHERE NO PICK STANDS BETWEEN THEM,
// AND FEEDS THE PICK'S ADMISSION WHERE THE PICK COMES SECOND.
static __always_inline u64 task_deadline(struct task_ctx *tctx, u64 now)
{
	if (!tctx->wait_since)
		tctx->wait_since = now;
	return tctx->wait_since;
}

// THE HAND-OFF ITSELF. A WAKER LEAVING ITS CORE FOR ITS PARTNER'S REPLY HANDS
// THE CORE TO THAT PARTNER: THE WAKEE GOES ONTO THE WAKER'S LOCAL DSQ, WHICH THE
// KERNEL RUNS THE MOMENT THE WAKER BLOCKS WITHOUT ASKING ops.dispatch, WHERE ON
// THE WAKER'S SEAT IT WAITED FOR THAT DISPATCH TO PULL IT, ON EVERY HOP (KAZEMI
// AND OTHERS, "GROUPER", arXiv:2609.14123, 2026). ONLY ON AN EMPTY SEAT, SO
// NOTHING QUEUED THERE IS JUMPED, AND ONLY WHERE THE LOCAL DSQ HOLDS NOTHING.
// THE ARRIVAL IS RECORDED ON THE SEAT'S CLOCK, SO THE BAND BOUNDS A WAKER THAT
// KEEPS RUNNING AS IT BOUNDS ANY RESIDENT A SEATED WAKEE WAITS BEHIND.
static __always_inline bool hand_off(struct task_struct *p, struct task_ctx *tctx,
				     s32 cpu, u64 sl, u64 now)
{
	if ((u64)cpu >= nr_cpu_ids || scx_bpf_dsq_nr_queued((u64)cpu) ||
	    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu))
		return false;
	if (tctx)
		task_deadline(tctx, now);
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)cpu, sl, 0);
	qclock_arrive(tctx, (u64)cpu, now);
	return true;
}

// STANDING: HAS THIS TASK CONSUMED A FULL CoDel TARGET ON EACH OF ITS LAST
// STANDING_CONFIRM RUNS? ONE MEASURED QUANTITY AGAINST THE LIVE TARGET, WITH NO
// INVENTED THRESHOLD -- THE BOUNDARY IS ONE TARGET BY CONSTRUCTION.
// THE CONFIRM DEPTH IS THE MEMORY A SINGLE RUN LACKS: A HOG THAT BLOCKS ONCE
// READS AS DRAINED ON ONE SAMPLE. A FRESH FORK CARRIES 0 AND IS NOT STANDING.
#define STANDING_CONFIRM 2u
#define STANDING_CAP     8u

static __always_inline bool is_standing(const struct task_ctx *tctx)
{
	return tctx && tctx->standing_runs >= STANDING_CONFIRM;
}

static __always_inline u64 task_slice(const struct task_ctx *tctx,
				      const struct tuning_knobs *knobs)
{
	u64 base_slice = knobs ? knobs->slice_ns : 1000000;
	u64 base;

	// A TASK THAT HAS NOT STOOD ON A CPU FOR A FULL TARGET GETS THE BASE SLICE
	// AND NOTHING FURTHER. THE PREDICATE IS THE DRAIN FACT stopping() ALREADY
	// MEASURED, PRICED IN THE GATE'S OWN UNIT.
	if (!is_standing(tctx)) {
		base = base_slice;
		if (base < SLICE_MIN_NS)
			base = SLICE_MIN_NS;
		return base;
	}

	// STANDING: THE BATCH CEILING, tau-DERIVED IN apply_tau_scaling().
	// WEIGHT-SCALED: HIGHER BEHAVIORAL WEIGHT = LONGER SLICE.
	u64 batch_ceil = knobs ? knobs->batch_slice_ns : 20000000;
	if (batch_ceil < SLICE_MIN_NS)
		batch_ceil = SLICE_MIN_NS;

	base = batch_ceil * tctx->cached_weight >> 7;
	if (base > batch_ceil)
		base = batch_ceil;

	// PRICED IN CoDel TARGETS, LIKE EVERY OTHER BOUND HERE. A RESIDENT MAY HOLD
	// THE CPU FOR SLICE_STANDING_TARGETS OF THE LIVE TARGET AND NO LONGER.
	// THE KNOB ALONE WOULD PUT A HARD 15.6MS QUANTUM ON THIS PATH, AND A LAUNCH
	// LANDING ON A CPU WHOSE RESIDENT WAS JUST GRANTED ONE WAITS THE WHOLE
	// THING -- A STALL THAT QUANTIZES TO THE SLICE IS NOT A TAIL.
	// THE KNOB KEEPS ITS JOB AS THE OTHER BOUND: THE TARGET'S BOUND ONLY EVER
	// LOWERS THE SLICE, NEVER RAISES IT.
	u64 target_bound = codel_target_ns * SLICE_STANDING_TARGETS;
	if (target_bound && base > target_bound)
		base = target_bound;

	if (base < SLICE_MIN_NS)
		base = SLICE_MIN_NS;

	return base;
}

// WHETHER A TASK'S RUNS WAKE A BURST, BY THEIR AVERAGE (BURST_MIN_WAKES).
static __always_inline bool burst_waker(const struct task_ctx *c)
{
	return c->avg_run_wakes >= (BURST_MIN_WAKES << RUN_WAKES_FRAC);
}

// WHETHER A WAKE ANSWERS ITS WAKEE'S BURST: THE WAKEE'S RUNS WAKE A BURST AND
// THE WAKER IS ONE OF THE TASKS IT WAKES, WHOSE OWN LEDGER NAMES THE WAKEE AS
// ITS PARTNER. A RECEIVER THAT MANY SENDERS WAKE NAMES NONE OF THEM, SO A SENDER
// IT WAKES FROM A FULL BUFFER IS NO BURST'S ANSWER. current IS THE WAKER.
static __always_inline bool burst_answers(const struct task_struct *p,
					  const struct task_ctx *tctx)
{
	const struct task_ctx *wc = lookup_task_ctx(bpf_get_current_task_btf());

	return burst_waker(tctx) && wc && wc->last_waker_pid == p->pid &&
	       wc->same_waker_runs >= PAIR_OBS_MIN;
}

// THE BURST'S PLAN, FILLED, ONE CLASS A PASS OVER THE WAKER'S AFFINITY RANK:
// THE CPUs OF WHOLE IDLE CORES, THEN EVERY OTHER IDLE CPU, THEN THE CPUs WHOSE
// RESIDENT HAS NOT SLEPT FOR THE STARVATION BOUND, EACH CLASS IN RANK ORDER.
// THE RANK CLIMBS THE MOVE CLASSES, SO RANK ORDER IS NEAREST FIRST BY THE
// MOVE'S PRICE. THE WALK ENDS AT THE NODE'S EDGE, WHERE THE IDLE MASKS IT
// READS END. NOTHING IS CLAIMED: A CPU IS LISTED, NOT HELD.
struct plan_fill_ctx {
	const struct cpumask *idle;
	const struct cpumask *smt;
	u64 now;
	u32 base;
	u32 slot;
	s32 node;
	u32 cls;
};

static int plan_fill_step(u32 i, void *ctx_)
{
	struct plan_fill_ctx *c = ctx_;
	u32 key = c->base + i;
	u32 *val = bpf_map_lookup_elem(&affinity_rank, &key);
	if (!val || *val == (u32)-1)
		return 1;
	s32 peer = (s32)*val;
	if (!seat_ok(peer))
		return 0;
	if (__COMPAT_scx_bpf_cpu_node(peer) != c->node)
		return 1;
	struct burst_plan *bp = &burst_plan[cpu_slot(c->slot)];
	u32 n = bp->len;
	if (n >= BURST_PLAN_MAX)
		return 1;
	bool idle = c->idle && bpf_cpumask_test_cpu(peer, c->idle);
	bool core = idle && c->smt && bpf_cpumask_test_cpu(peer, c->smt);
	if (c->cls == 0) {
		if (!core)
			return 0;
	} else if (c->cls == 1) {
		if (!idle || core)
			return 0;
	} else {
		u64 awake = run_awake_ns[cpu_slot((u32)peer)];
		if (idle || !awake || awake > c->now || c->now - awake < lag_cap_ns)
			return 0;
	}
	bp->cpu[n & (BURST_PLAN_MAX - 1)] = (s16)peer;
	bp->preempt[n & (BURST_PLAN_MAX - 1)] = c->cls == 2;
	bp->len = n + 1;
	return 0;
}

static __always_inline void plan_fill(struct burst_plan *bp, s32 waker_cpu,
				      u32 wslot, u64 run, u64 now)
{
	bp->run = run;
	bp->filled = now;
	bp->len = 0;
	bp->next = 0;
	s32 node = __COMPAT_scx_bpf_cpu_node(waker_cpu);
	const struct cpumask *idle = __COMPAT_scx_bpf_get_idle_cpumask_node(node);
	const struct cpumask *smt = __COMPAT_scx_bpf_get_idle_smtmask_node(node);
	struct plan_fill_ctx fc = {
		.idle = idle, .smt = smt, .now = now,
		.base = (u32)waker_cpu * MAX_AFFINITY_CANDIDATES,
		.slot = wslot, .node = node, .cls = 0,
	};
	bpf_loop(MAX_AFFINITY_CANDIDATES, plan_fill_step, &fc, 0);
	fc.cls = 1;
	bpf_loop(MAX_AFFINITY_CANDIDATES, plan_fill_step, &fc, 0);
	fc.cls = 2;
	bpf_loop(MAX_AFFINITY_CANDIDATES, plan_fill_step, &fc, 0);
	scx_bpf_put_idle_cpumask(smt);
	scx_bpf_put_idle_cpumask(idle);
}

// THE BURST'S PLAN, TAKEN: FROM ITS NEXT ENTRY ON, THE FIRST CPU THE WAKEE MAY
// RUN ON THAT IS STILL WHAT THE PLAN LISTED. AN IDLE CPU IS TAKEN BY ONE CLAIM.
// A RESIDENT IS TAKEN FROM WHILE IT HAS STILL NOT SLEPT, IS A sched_ext TASK
// AND NOTHING WAITS ON ITS SEAT OR ITS LOCAL DSQ, WHERE THE WAKEE IS CUT IN.
// NOR IS IT TAKEN FROM WHILE A CUT ONTO ITS SEAT IS NEWER THAN ITS RUN: A WAKE
// ACROSS AN L3 IS INSERTED ONLY WHEN ITS IPI LANDS, SO THE LOCAL DSQ READS
// EMPTY MEANWHILE, AND A PLAN FILLED AGAIN IN THAT WINDOW CUT A SECOND WAKEE
// ONTO THE SAME RESIDENT: ON ipc's 4-CORE FAN-OUT, THE PARENT ON THE OTHER L3,
// TWO LEAVES SENT TO ONE CPU, THE SECOND STARTING 1.2 ms AFTER ITS WAKE. AN
// ENTRY PASSED OVER IS SPENT.
struct plan_take_ctx {
	const struct task_struct *p;
	u64 now;
	u32 slot;
	u32 start;
	u32 len;
	u32 next;
	s32 found;
	bool preempt;
};

static int plan_take_step(u32 i, void *ctx_)
{
	struct plan_take_ctx *c = ctx_;
	u32 k = c->start + i;
	if (k >= c->len || k >= BURST_PLAN_MAX)
		return 1;
	c->next = k + 1;
	struct burst_plan *bp = &burst_plan[cpu_slot(c->slot)];
	s32 cpu = bp->cpu[k & (BURST_PLAN_MAX - 1)];
	if (!seat_ok(cpu) || !bpf_cpumask_test_cpu(cpu, c->p->cpus_ptr))
		return 0;
	if (!bp->preempt[k & (BURST_PLAN_MAX - 1)]) {
		if (!scx_bpf_test_and_clear_cpu_idle(cpu))
			return 0;
		c->found = cpu;
		c->preempt = false;
		return 1;
	}
	u32 cs = cpu_slot((u32)cpu);
	u64 awake = run_awake_ns[cs];
	if (!awake || awake > c->now || c->now - awake < lag_cap_ns)
		return 0;
	if (scx_bpf_dsq_nr_queued((u64)cpu) ||
	    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu))
		return 0;
	if (pcpu_qclock[cs].cut_ns > run_start_ns[cs])
		return 0;
	struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (!curr || (curr->flags & PF_IDLE) ||
	    !(curr->scx.flags & SCX_TASK_QUEUED))
		return 0;
	c->found = cpu;
	c->preempt = true;
	return 1;
}

static __always_inline s32 plan_take(struct burst_plan *bp,
				     const struct task_struct *p, u32 wslot,
				     u64 now, bool *preempt)
{
	struct plan_take_ctx tc = {
		.p = p, .now = now, .slot = wslot,
		.start = bp->next, .len = bp->len, .next = bp->next,
		.found = -1, .preempt = false,
	};
	bpf_loop(BURST_PLAN_MAX, plan_take_step, &tc, 0);
	bp->next = tc.next;
	*preempt = tc.preempt;
	return tc.found;
}

// A BURST, PLACED ONCE FROM ITS WAKER'S SIDE. THE FIRST FAN-OUT WAKE OF A RUN,
// FROM A TASK WHOSE RUNS WAKE A BURST ON AVERAGE (burst_waker) AND THAT HAS
// ISSUED FEWER WAKES IN THIS RUN THAN THAT AVERAGE, FILLS ITS CPU's
// PLAN FOR THE RUN, AND EACH FAN-OUT WAKE OF THAT RUN TAKES THE PLAN'S NEXT CPU
// ITS WAKEE MAY RUN ON. A WAKE-ALL COSTS ITS WAKER A DESTINATION CHOSEN PER
// LEAF, IN SERIES (LOZI AND LAWALL, "LIGHTNING-SPEED FUTEXES",
// arXiv:2612.03917, 2026), AND A JOB'S TASKS PLACED AS ONE BATCH REACH ZERO
// QUEUEING DELAY WITH FEWER PROBES THAN TASKS PLACED ONE AT A TIME (WENG AND
// WANG, "ACHIEVING ZERO ASYMPTOTIC QUEUEING DELAY FOR PARALLEL JOBS",
// arXiv:2004.02081, 2020). THE RUN'S LAST WAKE TAKES THE PLAN LIKE THE REST: A
// WAKER THAT WAKES SEVERAL NEED NOT BLOCK AFTER THE LAST, AND ipc's PARENT
// READS ITS CHILDREN'S REPLIES FIRST. ITS TWELFTH CHILD, SEATED ON THE
// PARENT'S CPU AS THE LAST BY THE AVERAGE, STARTED 25 us AFTER ITS WAKE AT THE
// MEDIAN AND 696 us AT p99, WHERE THE ELEVEN BEFORE IT STARTED IN 4.3 TO 5.5
// us, AND THE FAN-OUT's p99 READ 1,072 us AGAINST 181. A SPENT PLAN IS FILLED
// AGAIN, ONCE A WAKE, FROM WHAT THE NODE HOLDS THEN, SO A CPU AN EARLIER WAKEE
// OF THE RUN HAS LEFT IS ONE TO TAKE AGAIN. A PLAN THAT LISTED NOTHING IS
// FILLED AGAIN ONCE THE WAKEE'S AVERAGE RUN HAS PASSED SINCE ITS FILL, WHEN AN
// EARLIER WAKEE MAY HAVE LEFT: A FAN-OUT WAKES ONE MORE TASK THAN THE OTHER
// CPUs, SO ITS LAST WAKE OF A ROUND FINDS THE PLAN EMPTY, AND ON ipc's 8-CORE
// FAN-OUT, WHERE THE PARENT'S RUN SPANS ROUNDS, NEVER FILLING IT AGAIN IN THE
// RUN LEFT EVERY LATER ROUND OF IT WITHOUT A PLAN: SIX LEAVES OF ONE ROUND
// QUEUED ON THE PARENT'S CPU, EACH STARTING 500 us AFTER ITS WAKE, AND THE p99
// READ 594 us. A WAKEE TAKEN TO A RESIDENT'S CPU IS CUT IN THERE,
// ON THE LOCAL DSQ, AND ITS INSERT CARRIES THE PREEMPT IN PLACE OF THE KICK. A
// WAKE ACROSS AN L3 IS QUEUED ON ITS TARGET (SCX_OPS_ALLOW_QUEUED_WAKEUP) AND
// INSERTED THERE WHEN THE WAKE'S IPI ARRIVES, AFTER select_cpu's KICK HAS
// LEFT. A KICK THAT LANDS FIRST FINDS NOTHING QUEUED, dispatch() KEEPS THE
// RESIDENT WITH A FRESH SLICE, AND THE WAKEE INSERTED BEHIND IT WAITS THE
// SLICE OUT: ON ipc's 12-CORE FAN-OUT 89 OF 29,257 PLACEMENTS ACROSS THE L3
// WAITED OVER 400 us, THEIR WAKES TAKING 9.6 us FROM sched_waking TO
// sched_wakeup AT THE MEDIAN AGAINST 4.6 FOR ALL OF THEM. THE PREEMPT ON THE
// INSERT LANDS WITH THE WAKEE. A SYNC WAKE THE PLAN CANNOT SEAT TAKES THE
// WAKER'S OWN CPU WHILE THE WAKER READS AS LEAVING, BY THE LEAVE WINDOW THE
// SYNC SEAT READS: ITS QUEUE IS SERVED THE MOMENT THE WAKER BLOCKS. ANY OTHER
// WAKE THE PLAN CANNOT SEAT WALKS AS BEFORE. A WAKEE WHOSE OWN WARM CPU IS IDLE
// TAKES IT BY ONE CLAIM BEFORE THE PLAN IS READ, AND A CLAIMED IDLE SEAT IS
// HANDED OFF LEAN (seat_handoff_fast), AS THE WALK HANDS IT: WITH EVERY WAKE OF
// THE FRAME'S FUTEX CALL TAKING THE PLAN AND SEATED THROUGH seat_task, PACED'S
// JOB WAKE MEDIAN READ 17.5 us AGAINST 14.6 TO 14.7. RETURNS THE CPU THE WAKEE
// WAS SEATED ON, OR -1.
//
// A SYNC WAKE IS A FAN-OUT ONLY TO A BURST'S PLAN. ONE THAT IS NO BURST'S, AS
// THE RUN'S LAST WAKE BY THE AVERAGE WITH NO PLAN FILLED, WALKS AS THE SYNC
// WAKE IT IS, ITS PAIR LEDGER READ AS BEFORE (burst_none). WALKED AS A FAN-OUT
// IT LOST THE WAKER'S SEAT AND QUEUED ON ITS OWN CPU BEHIND THE HOG THERE TO
// THE TICK: ON ipc's 2-CORE FAN-OUT, WHERE THE RUN'S SECOND WAKE IS ITS LAST,
// THE p99.9 READ 1,236 us AGAINST 399. A BURST'S WAKE THE PLAN RAN DRY FOR
// WALKS AS THE FAN-OUT IT IS: WALKED AS A SYNC WAKE, 8 CORES' p99 READ 206 us
// AGAINST 88.
static __always_inline s32 burst_none(struct task_ctx *tctx, u64 wake_flags)
{
	if (wake_flags & SCX_WAKE_SYNC)
		tctx->fanout_wake = 0;
	return -1;
}

static __always_inline s32 burst_take(struct task_struct *p,
				      struct task_ctx *tctx, s32 waker_cpu,
				      u64 wake_flags, struct panda_stats *s)
{
	if (!(wake_flags & SCX_WAKE_TTWU) || (u64)waker_cpu >= nr_cpu_ids ||
	    is_migration_disabled(p) || !wake_by_task())
		return burst_none(tctx, wake_flags);
	struct task_struct *waker = bpf_get_current_task_btf();
	const struct task_ctx *wc = lookup_task_ctx(waker);
	if (!wc)
		return burst_none(tctx, wake_flags);
	u32 wslot = cpu_slot((u32)waker_cpu);
	struct burst_plan *bp = &burst_plan[wslot];
	u64 run = run_start_ns[wslot];
	u64 now = bpf_ktime_get_ns();
	bool planned = bp->run == run;
	if (!planned && (!burst_waker(wc) ||
			 (wc->run_wakes << RUN_WAKES_FRAC) >= wc->avg_run_wakes))
		return burst_none(tctx, wake_flags);
	bool preempt = false;
	s32 cpu = -1;
	s32 warm = tctx->last_cpu;
	if (seat_ok(warm) && bpf_cpumask_test_cpu(warm, p->cpus_ptr) &&
	    scx_bpf_test_and_clear_cpu_idle(warm))
		cpu = warm;
	if (cpu < 0 && planned)
		cpu = plan_take(bp, p, wslot, now, &preempt);
	if (cpu < 0 && (!planned || bp->len || now - bp->filled > tctx->avg_run_ns)) {
		plan_fill(bp, waker_cpu, wslot, run, now);
		cpu = plan_take(bp, p, wslot, now, &preempt);
	}
	bool sync = wake_flags & SCX_WAKE_SYNC;
	if (cpu < 0) {
		if (!sync || waker_staying() ||
		    !bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr))
			return -1;
		cpu = waker_cpu;
	}
	if (sync)
		update_pair_ledger(tctx, waker->pid);
	struct tuning_knobs *knobs = get_knobs();
	bool claimed = cpu != waker_cpu && !preempt;
	if (!claimed || !seat_handoff_fast(p, tctx, cpu, knobs)) {
		u64 sl = task_slice(tctx, knobs);
		u64 snow = bpf_ktime_get_ns();
		// THE WAKER'S OWN CPU TAKES NO KICK: IT RUNS THE WAKER, WHICH DROPS AN
		// IDLE KICK, AND THE CPU THIS WAKE RETURNS IS THE ONE IT IS QUEUED ON.
		seat_task(p, tctx, cpu, claimed ? cpu : -1,
			  (u64)cpu, sl, task_deadline(tctx, snow), preempt,
			  preempt ? SCX_KICK_PREEMPT
			  : cpu == waker_cpu ? KICK_NONE : SCX_KICK_IDLE,
			  preempt ? SCX_ENQ_PREEMPT : 0, snow);
	}
	tctx->dispatch_path = claimed ? 0 : 1;
	if (s) {
		s->nr_dispatches += 1;
		if (preempt)
			s->nr_hard_kicks += 1;
		else if (cpu == waker_cpu)
			s->nr_kick_declined += 1;
		else
			s->nr_idle_hits += 1;
	}
	return cpu;
}

// A BURST'S WAKER PASSED OVER ON ITS OWN CPU MOVES. A WAKER WHOSE WAKEES ANSWER
// BEFORE IT BLOCKS RUNS ON LIKE A HOG, AND THE TASK PINNED TO ITS CPU IS OWED
// THAT CPU: ON ipc's 12-CORE FAN-OUT THE PARENT WAS SWITCHED OUT RUNNABLE 382
// TIMES, 997 us AT THE MEDIAN, AND IN 326 OF THE 361 WAITS PAST 400 us THAT
// CPU's PINNED HOG RAN IN ITS PLACE TO THE NEXT TICK: THE FAN-OUT's p99 READ
// 1,062 us. A REQUEUE THAT FINDS WORK WAITING TO TAKE ITS CPU TAKES THE PLAN'S
// NEXT CPU INSTEAD, FILLED FROM ITS OWN CPU AS ITS WAKES' PLAN IS: AN IDLE ONE
// BY ONE CLAIM, OR ONE WHOSE RESIDENT HAS NOT SLEPT FOR THE STARVATION BOUND,
// CUT IN WITH THE PREEMPT ON THE INSERT. NO RESIDENT IS SPARED FOR A RUN JUST
// BEGUN: THE BURST'S OWN CUTS RESTART EVERY HOG'S RUN THOUSANDS OF TIMES A
// SECOND, AND SPARING THEM LEFT THE PARENT NO CPU TO TAKE, 407 REQUEUES AT 993
// us. THE CPU IT LEAVES GOES TO THE WORK THAT WAITED FOR IT. A WAKER DISPLACED
// BY ANOTHER TASK'S CUT MOVES LIKE ANY OTHER: RESUMED AT ITS LANE'S HEAD IT
// STOOD BEHIND THE HOG A CUT BEFORE IT HAD RESUMED THERE, AND ON ipc's 8-CORE
// FAN-OUT A SYSTEM TASK'S CUT OF 5 us COST THE PARENT 0.6 TO 1.4 ms, TO THE
// TICK. RETURNS THE CPU, OR -1; preempt SAYS WHETHER A RESIDENT WAS CUT.
static __always_inline s32 burst_hop(struct task_struct *p,
				     struct task_ctx *tctx, s32 cpu,
				     u64 enq_flags, bool *preempt)
{
	u32 slot = cpu_slot((u32)cpu);
	u64 now = bpf_ktime_get_ns();
	if (!scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu) &&
	    !scx_bpf_dsq_nr_queued((u64)cpu) &&
	    !scx_bpf_dsq_nr_queued(lane_dsq((u32)cpu)))
		return -1;
	struct burst_plan *bp = &burst_plan[slot];
	plan_fill(bp, cpu, slot, run_start_ns[slot], now);
	s32 hop = plan_take(bp, p, slot, now, preempt);
	if (hop < 0)
		return -1;
	u64 sl = task_slice(tctx, get_knobs());
	u64 snow = bpf_ktime_get_ns();
	seat_task(p, tctx, hop, *preempt ? -1 : hop, (u64)hop, sl,
		  task_deadline(tctx, snow), *preempt,
		  *preempt ? SCX_KICK_PREEMPT : SCX_KICK_IDLE,
		  enq_flags | (*preempt ? SCX_ENQ_PREEMPT : 0), snow);
	return hop;
}

// SCHEDULING CALLBACKS

// SELECT_CPU: FAST-PATH IDLE CPU DISPATCH TO PER-CPU DSQ
// DISPATCHES TO NAMED PER-CPU DSQ (u64)cpu -- VISIBLE TO WORK STEALING
// AND SOJOURN RESCUE.
// THE CPU IS IDLE SO IT ENTERS dispatch() IMMEDIATELY AND DRAINS.
s32 BPF_STRUCT_OPS(panda_select_cpu, struct task_struct *p,
		   s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;

	// THE SEAT LADDER: A PARTNER'S SYNC HANDOFF TAKES THE WAKER'S CORE, THEN THE
	// IDLE WALK TAKES THE NEAREST IDLE CPU IN THE ANCHOR'S L3, AND ONLY WHEN THE
	// WALK FINDS NONE DOES A HOME NO DEARER THAN LEAVING HOLD THE WAKEE
	// (warm_seat_pick, BELOW THE WALKS).
	// ONE FETCH OF THE TASK'S CONTEXT FOR THE WHOLE DECISION. IT WAS FETCHED
	// AGAIN IN EACH BLOCK BELOW, UP TO FOUR bpf_task_storage_get CALLS ON ONE
	// WAKE; THE KERNEL'S RUN ACCOUNTING READ select_cpu AT 1,445 ns A CALL ON
	// THE WAKER'S OWN CRITICAL PATH, AND THE REPEATS WERE THE CHEAPEST CUT.
	struct task_ctx *tctx = lookup_task_ctx(p);
	// THE STATISTICS ARE LOOKED UP ONCE A WAKE, AND THE POINTER IS HANDED TO THE
	// SEAT'S PRICE, THE HOLD AND THE PLAN, WHICH EACH LOOKED THEM UP AGAIN.
	struct panda_stats *s = get_stats();
	if (tctx) {
		tctx->sync_wake = (wake_flags & SCX_WAKE_SYNC) ? 1 : 0;
		tctx->burst_answer = (wake_flags & SCX_WAKE_SYNC) &&
				     wake_by_task() && burst_answers(p, tctx) ? 1 : 0;
		tctx->fanout_wake = fanout_wake(p, tctx, wake_flags) ? 1 : 0;
		tctx->wake_waker = (u32)bpf_get_current_task_btf()->pid + 1;
	}

	// SET WHEN THE SYNC BLOCK WALKS last_cpu's affinity_rank AND FINDS NO NEAR
	// IDLE: normal_path BELOW WOULD RE-WALK THE IDENTICAL RANK FOR THE
	// IDENTICAL RESULT, SO IT SKIPS. ONLY FIRES FOR SYNC WAKES WHOSE
	// prev_cpu == last_cpu; NON-SYNC WAKES LEAVE IT FALSE (normal_path WALKS ONCE).
	bool last_cpu_idle_miss = false;
	s32 waker_cpu = bpf_get_smp_processor_id();

	// A BURST'S FAN-OUT WAKE TAKES ITS WAKER'S PLAN AHEAD OF EVERY SEAT BELOW.
	if (tctx && tctx->fanout_wake) {
		s32 planned = burst_take(p, tctx, waker_cpu, wake_flags, s);
		if (planned >= 0)
			return planned;
	}

	// WAKE_SYNC LOCALITY: PREFER AN IDLE CPU NEAR THE WAKEE'S WARM CORE. THIS IS
	// A LOCALITY-OPTIMIZED SPREAD -- IT PLACES ONLY WHEN AN IDLE CORE IS FOUND
	// IN THE WARM CORE'S L3, SO IT STAYS WARM AND WORK-CONSERVING, NEARER THAN
	// THE ANY-IDLE PICK scx_bpf_select_cpu_dfl MAKES BELOW. IF NO NEAR IDLE,
	// FALL THROUGH TO THE dfl SEARCH (ANY IDLE ANYWHERE); UNDER TRUE SATURATION
	// THE TASK GOES TO enqueue, LANDS ON A STEALABLE PER-CPU DSQ, AND THE
	// dispatch FLOW STEAL ROUTES IT BY BACKLOG AND DISTANCE.
	if (wake_flags & SCX_WAKE_SYNC) {
		// THE PAIR LEDGER'S ONE FUNCTION. enqueue's update_pair_ledger DOES
		// NOT RUN WHEN select_cpu DISPATCHES, SO THIS PATH ADVANCES IT THROUGH
		// THE SAME FUNCTION; A SYNC WAKE select_cpu DOES NOT DISPATCH ADVANCES
		// IT HERE AND AGAIN IN enqueue, THE DOUBLE ADVANCE THE PARTNER SEAT AND
		// THE WARM HOLD ARE TUNED TO.
		// THE WAKER IS current. ITS pid IS READ OFF THE TASK, THE SAME VALUE
		// bpf_get_current_pid_tgid() CARRIED IN ITS LOW WORD, SO THE LEDGER
		// ADVANCES AS BEFORE; WHERE THE VERIFIER INLINES
		// bpf_get_current_task_btf() THE HELPER CALL IS GONE.
		if (tctx)
			update_pair_ledger(tctx, bpf_get_current_task_btf()->pid);
		// PIPE-PARTNER CO-LOCATION. ON A SYNC WAKE THE WAKER IS ABOUT TO BLOCK,
		// SO ITS CORE FREES IN MICROSECONDS AND WHAT IT JUST PRODUCED IS STILL
		// CACHE-HOT. FOR A DEMONSTRATED 1:1 PARTNER, SEAT THE WAKEE ON THE
		// WAKER'S OWN PER-CPU DSQ -- THE ONE PLACE WE QUEUE ON A BUSY CORE
		// INSTEAD OF FLEEING TO A COLD IDLE SIBLING -- SO THE HANDOFF COSTS A
		// LOCAL DRAIN RATHER THAN A CROSS-CPU WAKE. WITHOUT IT THE PAIR SPLITS,
		// THE WAKER'S RUNQUEUE EMPTIES, AND KEEP_RUNNING HANDS IT THE CORE FOR
		// MILLISECONDS WHILE THE PARTNER WAITS OUT A FULL CoDel TARGET.
		// THE GATE IS THE PID-KEYED PAIR LEDGER. THE POPCOUNT IT REPLACES WAS
		// MONOTONE, SO A GENUINE PAIR LOOKED LESS PAIR-LIKE THE LONGER IT RAN.
		// A CALLER BLOCKING ON ITS CALL HANDS ITS CORE TO THE CALLEE, AND THE
		// REPLY HANDS IT BACK (KAZEMI AND OTHERS, "GROUPER", arXiv:2609.14123,
		// 2026): ON EVERY PART, ONE L3 OR MANY, SINCE THE CORE'S OWN L1 AND L2
		// ARE WHAT THE HAND-OFF KEEPS. A FAN-OUT'S LEAF, WHOSE WAKER'S LEDGER
		// DOES NOT NAME IT, IS NO PARTNER HERE (fanout_wake).
		if (is_handoff_partner(tctx) && !tctx->fanout_wake &&
		    (u64)waker_cpu < nr_cpu_ids &&
		    bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr)) {
			struct tuning_knobs *knobs = get_knobs();
			u64 sl = tctx ? task_slice(tctx, knobs) : 1000000;
			// THE WAIT BASE AND THE PAIR-WARM READ STAND BACK TO BACK, ONE STORE
			// APART, SO ONE CLOCK SERVES BOTH. THE ARRIVAL KEEPS ITS OWN READ
			// AFTER THE INSERT, PAST THE PICK.
			u64 now = bpf_ktime_get_ns();
			// THE WAKER'S CORE, NOT ITS CPU. THE SEAT ABOVE ASSUMES THE WAKER
			// LEAVES IN MICROSECONDS; A SERVER THAT REPLIES AND KEEPS WORKING
			// DOES NOT. THE FRAME'S HUB HELD ITS CPU 5.2 us AT THE MEDIAN PAST
			// EACH OF ITS FOUR REPLIES A FRAME WHILE THE SIMULATION THREAD WAITED
			// BEHIND IT, AND THE HUB CPU'S SMT SIBLING WAS IDLE AT 98.9 PERCENT
			// OF THEM: 5.24 us FROM WAKE TO RUN AGAINST EEVDF'S 1.44 ON THAT
			// SIBLING, ABOUT 12.5 us OF THE SIMULATION THREAD'S FRAME. SO THE
			// WAKER'S SEAT IS PRICED BY WHAT THE WAKER HAS LEFT OF ITS HABIT AND
			// THE QUEUE ON IT, AGAINST WHAT WAKING THE NEAREST CPU AND MOVING
			// THE MESSAGE THERE ARE MEASURED TO COST, AND WHEN THE WAKER'S SEAT
			// IS DEARER THE WAKEE TAKES THAT IDLE CPU, SLOT 0 OF THE RANK: THE
			// WAKER'S SMT SIBLING, THE SAME CORE AND CACHES THE CO-LOCATION IS
			// FOR, WITHOUT THE WAIT. A PIPE PAIR WHOSE WAKER BLOCKS AT ONCE
			// PRICES NEAR ZERO AND KEEPS THE SEAT BELOW.
			// A WAKER LEAVING INSIDE THE LEAVE WINDOW HANDS ITS CORE STRAIGHT TO
			// THE WAKEE (hand_off), AS waker_staying READS LEAVING.
			bool leaves = false;
			{
				u32 skey = (u32)waker_cpu * MAX_AFFINITY_CANDIDATES;
				u32 *sib = bpf_map_lookup_elem(&affinity_rank, &skey);
				// THE WAKER IS current, SO WHAT IT HAS LEFT IS READ FROM ITS OWN
				// CPU'S HABIT SLOTS, NOT THROUGH seat_wait's REMOTE-RESIDENT
				// PATH: NO HABIT YET, OR PAST IT, READS AS NOT LEAVING, AS THE
				// GRANTED SLICE WOULD; A QUEUE ALREADY STANDING ON ITS SEAT ADDS.
				u32 wslot = cpu_slot((u32)waker_cpu);
				u64 wexp = run_expect_ns[wslot];
				u64 wran = now > run_start_ns[wslot] ? now - run_start_ns[wslot] : 0;
				leaves = wexp && (wran >= wexp || wexp - wran <= LEAVE_WINDOW_NS);
				s32 sc = (sib && *sib != (u32)-1) ? (s32)*sib : -1;
				bool waker_stays = sc >= 0 &&
					(!wexp || wran >= wexp ||
					 wexp - wran + queue_wait(&pcpu_qclock[wslot], now) >
						 wake_price(sc) +
						 move_price(sc, move_class(waker_cpu, sc)));
				if (waker_stays && seat_ok(sc) &&
				    bpf_cpumask_test_cpu(sc, p->cpus_ptr) &&
				    scx_bpf_test_and_clear_cpu_idle(sc)) {
					if (!seat_handoff_fast(p, tctx, sc, knobs)) {
						// THE CLAIMED SIBLING HAS WORK QUEUED: SEAT BEHIND IT
						// AND WAKE IT, AS seat_task DOES FOR A WAKE THAT MAY
						// NOT CUT.
						u64 sdl = tctx ? task_deadline(tctx, now) : now;
						scx_bpf_dsq_insert_vtime(p, (u64)sc, sl, sdl, 0);
						qclock_arrive(tctx, (u64)sc, bpf_ktime_get_ns());
						scx_bpf_kick_cpu(sc, SCX_KICK_IDLE);
					}
					if (tctx)
						tctx->dispatch_path = 0;
					if (s) {
						s->nr_idle_hits += 1;
						s->nr_dispatches += 1;
						cross_domain_bump(s, XDOM_SEL_TIGHT,
								  tctx ? tctx->last_cpu : -1, sc);
					}
					return sc;
				}
			}
			u64 dl = tctx ? task_deadline(tctx, now) : now;
			s32 dst_cpu;
			bool warm;
			u64 dst_dsq = pick_pcpu_dsq(p, waker_cpu, p->cpus_ptr,
						    true, true, now, &dst_cpu, &warm, s);
			// THE TIGHT SEAT NEVER CUTS: IT HANDS OFF OR QUEUES.
			if (warm)
				pair_warm_ns[cpu_slot((u32)dst_cpu)] = now;
			if (leaves && dst_cpu == waker_cpu &&
			    hand_off(p, tctx, waker_cpu, sl, bpf_ktime_get_ns()))
				goto tight_seated;
			scx_bpf_dsq_insert_vtime(p, dst_dsq, sl, dl, 0);
			qclock_arrive(tctx, dst_dsq, bpf_ktime_get_ns());
			// THE KICK IS ASYMMETRIC AND MUST STAY THAT WAY. PREEMPT ONLY WHEN
			// THE PICK MOVED THE SEAT OFF THE WAKER, WHERE NO IMMINENT YIELD
			// IS COMING. WHEN THE SEAT IS THE WAKER ITSELF, KICK_IDLE -- IT
			// BLOCKS IN MICROSECONDS AND ITS OWN STEP 0 TAKES THE WAKEE.
			// MAKING THIS UNCONDITIONAL WAS TRIED AND IT COLLAPSES THE BOX. A
			// 1:1 PAIR HOPS TENS OF THOUSANDS OF TIMES A SECOND, SO PREEMPTING
			// THE WAKER ON EVERY HOP IS ONE IPI PER WAKE: MEASURED H=59079
			// HARD KICKS AGAINST W=59079 WAKEUPS IN A SINGLE SECOND, AND
			// DISPATCH THROUGHPUT FELL 194665 -> 10342/s IN THE NEXT SAMPLE AND
			// NEVER RECOVERED. THE GATE IS NOT THE PROTECTION HERE -- THE PAIR
			// IS EXACTLY THE POPULATION THAT STORMS, BECAUSE IT IS THE ONE THAT
			// WAKES ITS PARTNER CONSTANTLY.
			scx_bpf_kick_cpu(dst_cpu,
				dst_cpu != waker_cpu ? SCX_KICK_PREEMPT
						     : SCX_KICK_IDLE);
tight_seated:
			if (tctx)
				tctx->dispatch_path = 0;
			if (s) {
				s->nr_idle_hits += 1;
				s->nr_dispatches += 1;
				cross_domain_bump(s, XDOM_SEL_TIGHT,
						  tctx ? tctx->last_cpu : -1,
						  dst_cpu);
			}
			return dst_cpu;
		}
	}

	// THE HOLD, ASKED ONCE: BY A SYNC WAKE WHOSE WALK PASSED AN IDLE CPU OVER
	// FOR ITS WAKER'S SEAT, OR BELOW THE WALKS. ITS SEAT, -1 WHERE IT RELEASES
	// THE WAKEE.
	// THE WAKE IS READ FROM wake_flags. select_cpu RUNS FOR A WAKE, A FORK OR
	// AN EXEC AND THE KERNEL SAYS WHICH; ran_since_wake CANNOT, SINCE runnable()
	// CLEARS IT ONLY AFTER select_cpu HAS RETURNED, AND READ HERE IT WAS THE
	// TASK'S LAST RUN: NO WAKE BUT A TASK'S FIRST EVER HELD, AND A PARTNER'S
	// ANCHORED ON last_cpu WHERE THE WAKE ARM ANCHORS ON home_cpu.
	bool wake = wake_flags & SCX_WAKE_TTWU;
	bool hold_asked = false;
	s32 hold = -1;

	if (wake_flags & SCX_WAKE_SYNC) {
		s32 anchor = seat_ok(prev_cpu) ? prev_cpu : waker_cpu;
		if ((u64)anchor < nr_cpu_ids) {
			// THE MOVE'S PRICE FROM BOTH ENDS OF THE MESSAGE. THE WAKER HANDS
			// ITS CORE TO ITS WAKEE, WHICH RUNS WHERE THE MESSAGE WAS JUST
			// WRITTEN (GROUPER, arXiv:2609.14123): THE WAKER'S SEAT IS PRICED
			// BY WHAT THE WAKER HAS LEFT AND THE WAKEE'S OWN REFILL THERE, AND
			// THE WARM CORE AND EVERY IDLE PEER PAY THE MESSAGE'S REFILL AS
			// WELL. ONE WAKEE TAKES THE WAKER'S SEAT: A WAKER FANNING OUT HANDS
			// ITS CORE TO ONE BRANCH, AND A SEAT ALREADY HOLDING WORK IS NOT
			// PRICED AS ONE ABOUT TO FREE. A LEAF fanout_wake NAMES TAKES NONE:
			// ITS WAKER WRITES ON TO THE REST.
			// THE REPLY HANDS THE CORE BACK: A WAKEE WHOSE OWN CPU ITS WAKER NOW
			// RUNS ON PRICES STAYING THERE, BEHIND THE TASK ABOUT TO HAND IT
			// BACK, WHERE IT TOOK THE NEAREST IDLE CPU UNPRICED. AN INTERRUPT'S
			// WAKE NAMES NO WAKER THERE AND WALKS AS BEFORE.
			u32 wslot = cpu_slot((u32)waker_cpu);
			bool waker_seat = (waker_cpu != anchor || wake_by_task()) &&
					  !(tctx && tctx->fanout_wake) &&
					  (u64)waker_cpu < nr_cpu_ids &&
					  bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr) &&
					  pcpu_qclock[wslot].arrivals <=
						  pcpu_qclock[wslot].departures;
			u64 wprice = waker_seat
				? seat_wait(waker_cpu, p, bpf_ktime_get_ns(), s) +
				  move_price(waker_cpu, move_class(anchor, waker_cpu))
				: (u64)-1;
			s32 target = find_idle_by_affinity(anchor, p->cpus_ptr, false,
							   wprice, waker_cpu);
			if (target >= 0) {
				struct tuning_knobs *knobs = get_knobs();
				s32 dst_cpu = target;
				if (!seat_handoff_fast(p, tctx, target, knobs)) {
					u64 sl = tctx ? task_slice(tctx, knobs)
						      : 1000000;
					// THE WALK CLAIMED target'S IDLE BIT, SO target IS THE
					// SEAT. SEATING ANYWHERE ELSE LEAVES THE CLAIMED CPU
					// IDLE WITH ITS BIT CLEAR, INVISIBLE TO EVERY LATER WALK
					// UNTIL IT NEXT RESCHEDULES.
					bool warm;
					u64 dst_dsq = pick_pcpu_dsq(p, target, p->cpus_ptr, is_handoff_partner(tctx), false, bpf_ktime_get_ns(), &dst_cpu, &warm, s);
					u64 now = bpf_ktime_get_ns();
					u64 dl = tctx ? task_deadline(tctx, now) : now;
					// THE PICK REDIRECTS dst_cpu OFF THE VERIFIED-IDLE target
					// ONLY WHERE target LEFT THE TASK'S MASK OR WENT OFFLINE,
					// ONTO A SEAT THAT MAY BE BUSY, WHERE SCX_KICK_IDLE IS A
					// NO-OP: PREEMPT WHEN THE SEAT MOVED AND THE WAKE MAY CUT,
					// IDLE OTHERWISE.
					if (seat_task(p, tctx, dst_cpu, target, dst_dsq, sl, dl,
						      wake_cuts(tctx),
						      dst_cpu != target && wake_cuts(tctx)
							      ? SCX_KICK_PREEMPT : SCX_KICK_IDLE,
						      0, now) != SEAT_CUT && warm)
						pair_warm_ns[cpu_slot((u32)dst_cpu)] = now;
				}
				if (tctx) {
					tctx->dispatch_path = 0;
				}
				if (s) {
					s->nr_idle_hits += 1;
					s->nr_dispatches += 1;
					cross_domain_bump(s, XDOM_SEL_SYNC, tctx ? tctx->last_cpu : -1, dst_cpu);
					if (dst_cpu != target)
						s->nr_spill_kick_preempt += 1;
				}
				return dst_cpu;
			}
			// THE WAKER'S SEAT COSTS LESS THAN EVERY IDLE CPU THE WALK
			// PRICED AND THAN THE HOLD, AT THE HOME THE WAKEE WOULD BE HELD ON:
			// THE WAKEE WAITS THERE, IN ORDER AND WITHOUT A CUT, FOR ITS WAKER
			// TO BLOCK, AND THE WAKER'S OWN STEP 0 TAKES IT. THE IDLE KICK
			// BRINGS BACK A WAKER THAT BLOCKED BEFORE THE INSERT. A HOLD THAT
			// RELEASES LEAVES dfl's ANY-IDLE PICK, WHICH THE WALK HAS ALREADY
			// FOUND NOTHING NEAR FOR, SO THE WAKER'S SEAT TAKES THE WAKEE. A
			// HOLD ON THE WAKER'S OWN CPU IS THAT SEAT, TAKEN HERE UNCUT: HELD,
			// IT WENT THROUGH enqueue, WHOSE WALK TAKES ANY IDLE CPU THE PRICE
			// PASSED OVER.
			u64 hold_cost = (u64)-1;
			if (waker_seat) {
				hold = warm_seat_pick(p, tctx, get_knobs(), wake, waker_cpu,
						      &hold_cost, s);
				hold_asked = true;
			}
			if (waker_seat && (wprice < hold_cost || hold == waker_cpu)) {
				struct tuning_knobs *knobs = get_knobs();
				u64 sl = tctx ? task_slice(tctx, knobs) : 1000000;
				u64 wnow = bpf_ktime_get_ns();
				u64 dl = tctx ? task_deadline(tctx, wnow) : wnow;
				handed_run_ns[wslot] = run_start_ns[wslot];
				seat_task(p, tctx, waker_cpu, -1, (u64)waker_cpu, sl, dl,
					  false, SCX_KICK_IDLE, 0, wnow);
				if (tctx)
					tctx->dispatch_path = 1;
				if (s) {
					s->nr_dispatches += 1;
					s->nr_soft_kicks += 1;
					cross_domain_bump(s, XDOM_SEL_SYNC,
							  tctx ? tctx->last_cpu : -1,
							  waker_cpu);
				}
				return waker_cpu;
			}
			// MISS: THE ANCHOR'S affinity_rank HAD NO NEAR IDLE. WHEN THE
			// ANCHOR IS THE WAKEE'S last_cpu, normal_path WOULD WALK THE
			// IDENTICAL FIXED RANK FOR THE IDENTICAL RESULT, SO RECORD THE
			// MISS AND SKIP IT. THE dfl PICK BELOW STILL TAKES A SIBLING
			// THAT IDLES IN THE GAP, SO NO WORK CONSERVATION IS LOST.
			if (tctx && anchor == tctx->last_cpu)
				last_cpu_idle_miss = true;
		}
	}

	// A WAKE A TASK ISSUED THAT ANSWERS ITS PARTNER: EACH LEDGER NAMES THE OTHER,
	// SO ITS WAKER BLOCKS ON THE REPLY (wake_answers_partner). A LEAVING WAKER
	// HANDS IT ITS LOCAL DSQ AS IT HANDS ANY SINGLE WAKE, BELOW; OTHERWISE THE
	// WALKS SEAT IT ON AN IDLE CPU, AND WHERE THEY FIND NONE IT TAKES ITS
	// WAKER'S SEAT BELOW THEM. WITH NO CPU OF ITS MASK IDLE ON THE NODE NO WALK
	// CAN SEAT IT, AND IT SKIPS THEM: BESIDE A HOG ON EVERY CPU THE WALKS RUN ON
	// EVERY HOP, AND helicoprion's PAIRS TURNED 480K ROUND TRIPS A SECOND
	// THROUGH THEM AGAINST 546K WITHOUT.
	bool answer = tctx && wake && !(wake_flags & SCX_WAKE_SYNC) &&
		      !tctx->fanout_wake &&
		      tctx->last_waker_pid == (s32)(tctx->wake_waker - 1) &&
		      is_handoff_partner(tctx) && (u64)waker_cpu < nr_cpu_ids &&
		      bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr) &&
		      wake_by_task() && wake_answers_partner(p);
	bool walk = true;
	if (answer) {
		const struct cpumask *idle =
			__COMPAT_scx_bpf_get_idle_cpumask_node(
				__COMPAT_scx_bpf_cpu_node(waker_cpu));
		walk = bpf_cpumask_intersects(idle, p->cpus_ptr);
		scx_bpf_put_idle_cpumask(idle);
	}

	// A SINGLE WAKE TAKES A LEAVING WAKER'S SEAT. A WAKE A TASK ISSUED, WITH NO
	// SYNC FLAG AND NO FAN-OUT, FROM A WAKER THAT READS AS LEAVING GOES STRAIGHT
	// ONTO THE WAKER'S LOCAL DSQ (hand_off), WHICH THE KERNEL RUNS THE MOMENT THE
	// WAKER BLOCKS: THE CORE HANDED BETWEEN COLLABORATING THREADS (KAZEMI AND
	// OTHERS, "GROUPER", arXiv:2609.14123, 2026). THE TEST OF LEAVING IS
	// waker_staying's, THE ONE THE TIGHT SEAT AND THE ANSWER READ: THE WAKER HAS
	// A HABIT ON ITS CPU AND HAS RUN PAST IT OR TO WITHIN LEAVE_WINDOW_NS OF ITS
	// END. AN EVENTFD, SEMAPHORE OR FUTEX WAKE CARRIES NO SCX_WAKE_SYNC, SO EACH
	// HOP OF SUCH A PAIR WAS PLACED AFRESH: THE WALKS SEATED IT ON AN IDLE CPU,
	// AND ONLY A PAIR WHOSE LEDGERS NAME EACH OTHER TOOK ITS WAKER'S CORE, AND
	// ONLY WITH NO CPU IDLE. THAT ANSWER STAYS THE ANSWER'S, BELOW, AND THIS
	// WRITES NO LEDGER. HANDED ITS WAKER'S CORE, helicoprion's IDLE PAIRS RUN
	// ON ONE CPU AND TURN 771K ROUND TRIPS A SECOND AGAINST 642K, THEIR
	// BLOCKED p99 10.5 us AGAINST 21.4.
	if (walk && tctx && wake && !(wake_flags & SCX_WAKE_SYNC) &&
	    !tctx->fanout_wake && (u64)waker_cpu < nr_cpu_ids &&
	    !waker_staying() && wake_by_task() &&
	    bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr) &&
	    hand_off(p, tctx, waker_cpu, task_slice(tctx, get_knobs()),
		     bpf_ktime_get_ns())) {
		tctx->dispatch_path = 0;
		if (s) {
			s->nr_dispatches += 1;
			cross_domain_bump(s, XDOM_SEL_TIGHT, tctx->last_cpu, waker_cpu);
		}
		return waker_cpu;
	}

	// WARM PLACEMENT, AHEAD OF THE dfl ANY-IDLE PICK. dfl IS TOPOLOGY-BLIND AND
	// CAN SEAT THE WAKEE ON A CROSS-DOMAIN IDLE CORE WITH A COLD L3, SO ANCHOR ON
	// THE WAKEE'S OWN LAST CORE AND SEARCH NEAR FIRST. FALLS THROUGH TO THE HOLD
	// AND dfl ONLY WHEN NOTHING NEAR IS IDLE, WHERE enqueue TIER 2 WARM-ANCHORS
	// IT.
	if (walk) {
		// FORK SEED: A FRESHLY FORKED THREAD HAS last_cpu = -1 FROM enable(), SO
		// IT WOULD SKIP THIS WARM PATH AND TAKE THE NODE-WIDE dfl PICK, WHICH
		// SCATTERS IT ACROSS THE DOMAIN BOUNDARY. ANCHOR A NEVER-RAN TASK ON
		// prev_cpu -- THE PARENT'S CPU AT FORK -- SO IT TAKES THE SAME PRICED
		// WARM ROUTE AN ESTABLISHED TASK TAKES. NO FORK BRANCH, NO BAIL GATE.
		s32 anchor = (tctx && tctx->last_cpu >= 0) ? tctx->last_cpu : prev_cpu;
		if (!last_cpu_idle_miss && tctx && seat_ok(anchor) &&
		    bpf_cpumask_test_cpu(anchor, p->cpus_ptr)) {
			// THE WARM CORE IF IDLE, ELSE THE NEAREST IDLE PEER IN RANK
			// ORDER. THE CLAIMED target IS THE SEAT, AS ON THE SYNC PATH
			// ABOVE.
			// THE ANCHOR PASSED ITS MASK TEST ON ENTRY TO THIS BLOCK, SO THE WALK
			// DOES NOT ASK IT AGAIN: ONE KFUNC ON EVERY WAKE THAT ENTERS HERE.
			// A CONFIRMED PARTNER WOKEN BY A TASK ON THE OTHER L3 WALKS ITS
			// WAKER'S RANK FIRST, THE SMT SIBLING AND THEN THAT L3. WHILE THE PAIR
			// STAYS SPLIT EVERY HOP'S MESSAGE CROSSES THE L3s, AND THE MOVE
			// CROSSES ONCE; A PARTNER HAS PAID THE CROSSING ON PAIR_OBS_MIN HOPS
			// ALREADY, MORE THAN THE MOVE COSTS, SO IT BUYS THE MOVE (AFFINITY
			// TAILOR, arXiv:2604.27915: THE PAIR'S WORK ON AS FEW L3s AS
			// POSSIBLE; GROUPER, arXiv:2609.14123: THE WAKE PRICED FROM ITS
			// WAKER'S CPU). A WAKER'S L3 WITH NOTHING IDLE IN REACH LEAVES THE
			// WALK TO THE WAKEE'S OWN. WALKED FROM THE WAKEE'S CPU ALONE,
			// helicoprion's IDLE ROUND TRIPS RAN IN TWO HUMPS, NEAR 8 us AND AT
			// 10 TO 11 us, THE SLOWER HOLDING 54 PERCENT OF THEM; WALKED FROM THE
			// WAKER'S IT HOLDS 31, AND THE PAIRS TURN 609K ROUND TRIPS A SECOND
			// AGAINST 573K.
			s32 target = -1;
			if (wake && !(wake_flags & SCX_WAKE_SYNC) && !tctx->fanout_wake &&
			    is_handoff_partner(tctx) && wake_by_task() &&
			    move_class(waker_cpu, anchor) == MOVE_FAR)
				target = find_idle_by_affinity(waker_cpu, p->cpus_ptr, false,
							       (u64)-1, -1);
			if (target < 0)
				target = find_idle_by_affinity(anchor, p->cpus_ptr, true,
							       (u64)-1, -1);
			if (target >= 0) {
				struct tuning_knobs *knobs = get_knobs();
				s32 seat_cpu = target;
				if (!seat_handoff_fast(p, tctx, target, knobs)) {
					u64 sl = task_slice(tctx, knobs);
					u64 now = bpf_ktime_get_ns();
					u64 dl = task_deadline(tctx, now);
					bool warm;
					u64 seat_dsq = pick_pcpu_dsq(p, target, p->cpus_ptr, is_handoff_partner(tctx), false, now, &seat_cpu, &warm, s);
					// THE PICK SEATS OFF THE VERIFIED-IDLE target ONLY WHERE IT
					// LEFT THE TASK'S MASK OR WENT OFFLINE, ONTO A SEAT THAT MAY
					// BE BUSY: PREEMPT WHEN THE SEAT MOVED AND THE WAKE MAY
					// CUT, IDLE OTHERWISE, WHICH IS THE WAIT A WAKE THAT MAY NOT
					// CUT IS GIVEN. THE WAIT BASE AND THE PICK SHARE ONE CLOCK; THE
					// ARRIVAL IS READ AFTER THE PICK, AS AT THE OTHER SEATS.
					if (seat_task(p, tctx, seat_cpu, target, seat_dsq, sl, dl,
						      wake_cuts(tctx),
						      seat_cpu != target && wake_cuts(tctx)
							      ? SCX_KICK_PREEMPT : SCX_KICK_IDLE, 0,
						      bpf_ktime_get_ns()) != SEAT_CUT && warm)
						pair_warm_ns[cpu_slot((u32)seat_cpu)] = now;
				}
				tctx->dispatch_path = 0;
				if (s) {
					s->nr_idle_hits += 1;
					s->nr_dispatches += 1;
					cross_domain_bump(s, XDOM_SEL_NORMAL, anchor, seat_cpu);
					if (seat_cpu != target)
						s->nr_spill_kick_preempt += 1;
				}
				return seat_cpu;
			}
		}
	}

	// AN ANSWER THE WALKS FOUND NO IDLE CPU FOR TAKES ITS WAKER'S SEAT. THE
	// WAKER BLOCKS ON THE REPLY, SO ITS CORE FREES IN MICROSECONDS WITH THE
	// MESSAGE IN ITS CACHES, WHERE THE HOLD'S CUT WOULD PREEMPT A RESIDENT ON
	// ANOTHER CPU (GROUPER, arXiv:2609.14123). A FUTEX OR EVENTFD WAKE CARRIES NO
	// SCX_WAKE_SYNC AND NEVER REACHED THE TIGHT SEAT: BESIDE A HOG ON EVERY CPU,
	// 2 PERCENT OF helicoprion's BLOCKED ROUND TRIPS RAN ON ONE CPU AGAINST
	// EEVDF's 90, AND ITS PAIRS TURNED 252K ROUND TRIPS A SECOND AGAINST 589K.
	// WHILE A CPU IS IDLE THE WALKS TAKE AN ANSWER WHOSE WAKER STAYS: THE WAKER'S
	// CPU FREES ONLY ONCE ITS OWN PATH TO SLEEP HAS RUN, AND IDLE PAIRS QUEUED ON
	// ITS SEAT TURNED A ROUND TRIP IN 10.0 TO 10.7 us AT THE MEDIAN, ACROSS TWO
	// CPUs IN 8.9, WHERE HANDED STRAIGHT TO ITS LOCAL DSQ AS ITS WAKER LEAVES
	// THEY TURN ONE IN 7.3. enqueue, WHICH
	// ADVANCES A NON-SYNC WAKE'S LEDGER, DOES NOT RUN FOR A WAKE SEATED HERE, SO
	// IT IS ADVANCED HERE. A WAKER LEAVING INSIDE THE LEAVE WINDOW HANDS ITS CORE
	// STRAIGHT TO THE WAKEE (hand_off).
	if (answer) {
		struct tuning_knobs *knobs = get_knobs();
		u64 now = bpf_ktime_get_ns();
		u64 dl = task_deadline(tctx, now);
		u64 sl = task_slice(tctx, knobs);
		s32 dst_cpu;
		bool warm;
		u64 dst_dsq = pick_pcpu_dsq(p, waker_cpu, p->cpus_ptr, true, true,
					    now, &dst_cpu, &warm, s);
		// THE ANSWER NEVER CUTS: IT HANDS OFF OR QUEUES.
		if (warm)
			pair_warm_ns[cpu_slot((u32)dst_cpu)] = now;
		update_pair_ledger(tctx, (s32)(tctx->wake_waker - 1));
		if (dst_cpu != waker_cpu || waker_staying() ||
		    !hand_off(p, tctx, waker_cpu, sl, bpf_ktime_get_ns())) {
			scx_bpf_dsq_insert_vtime(p, dst_dsq, sl, dl, 0);
			qclock_arrive(tctx, dst_dsq, bpf_ktime_get_ns());
			// AS AT THE TIGHT SEAT: THE WAKER'S OWN STEP 0 TAKES THE WAKEE
			// WHEN IT BLOCKS, SO THE KICK PREEMPTS ONLY A SEAT THE PICK MOVED
			// OFF IT.
			scx_bpf_kick_cpu(dst_cpu, dst_cpu != waker_cpu ? SCX_KICK_PREEMPT
								       : SCX_KICK_IDLE);
		}
		tctx->dispatch_path = 0;
		if (s) {
			s->nr_dispatches += 1;
			cross_domain_bump(s, XDOM_SEL_TIGHT, tctx->last_cpu, dst_cpu);
		}
		return dst_cpu;
	}

	// THE WALK FOUND NO IDLE SEAT NEAR THE ANCHOR, OR ONLY ONES DEARER THAN A
	// WAKER'S SEAT THAT COSTS MORE THAN THE HOLD.
	// A HOME WHOSE WAIT COSTS NO MORE THAN LEAVING HOLDS THE WAKEE: RETURN IT
	// WITHOUT DISPATCHING, SO enqueue SEATS IT WITH A PRICED KICK. THE HOLD
	// COMES BEFORE dfl, WHICH IGNORES DISTANCE AND WOULD TRADE A WARM HOME FOR
	// ANY IDLE CPU ON THE NODE.
	// A WAKE THAT MAY NOT CUT IS HELD, AND WAITS IN ORDER, ONLY WHILE ITS HOME'S
	// WAIT COSTS LESS THAN WAKING AN IDLE CPU AND THE FARTHEST MOVE: PRICED BY
	// THE LIVE TARGET, AS A WAKE THAT CUTS IS, IT WAITED OUT THE RESIDENT WHILE
	// ANOTHER CPU IDLED (heavy's JOB WAKE p99 339 us AGAINST 52).
	if (!hold_asked)
		hold = warm_seat_pick(p, tctx, get_knobs(), wake, -1, NULL, s);
	if (hold >= 0)
		return hold;

	// THE KERNEL'S PICK IS ASKED WITHOUT THE SYNC FLAG. WITH IT, WHILE ANY CPU
	// IS IDLE AND THE WAKER'S LOCAL DSQ IS EMPTY, THE PICK RETURNS THE WAKER'S
	// OWN BUSY CPU AS IDLE, AND THE HAND-OFF BELOW PUTS THE WAKEE ON THAT LOCAL
	// DSQ BEHIND THE RUNNING WAKER: NO KICK, NO CLOCK, AND NO THIEF OR BAND
	// THAT CAN REACH IT, UNTIL THE WAKER BLOCKS OR ITS SLICE ENDS. A WAKER THAT
	// DOES NOT BLOCK HELD dbus-broker 1.17 ms BEHIND wpa_supplicant ON A STEAM
	// DECK WITH CPUs IDLE. WHERE A WAKER'S SEAT IS WORTH TAKING THE TIGHT SEAT
	// ABOVE TAKES IT, PRICED BY WHAT THE WAKER HAS LEFT OF ITS HABIT; THE
	// KERNEL'S PICK TOOK IT UNPRICED.
	s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags & ~SCX_WAKE_SYNC,
					 &is_idle);
	s32 dst_cpu = cpu;

	if (is_idle) {
		struct tuning_knobs *knobs = get_knobs();
		if (!seat_handoff_fast(p, tctx, cpu, knobs)) {
			u64 sl = tctx ? task_slice(tctx, knobs) : 1000000;

			// PER-CPU DSQ PLACEMENT: cpu's OWN SEAT, WHICH ITS STEP 0 DRAINS.
			bool warm;
			u64 dst_dsq = pick_pcpu_dsq(p, cpu, p->cpus_ptr, is_handoff_partner(tctx), false, bpf_ktime_get_ns(), &dst_cpu, &warm, s);
			u64 now = bpf_ktime_get_ns();
			u64 dl = tctx ? task_deadline(tctx, now) : now;
			// `cpu` IS THE VERIFIED-IDLE dfl PICK. THE PICK REDIRECTS dst_cpu
			// ONLY OFF A cpu THAT WENT OFFLINE, ONTO A SEAT THAT MAY BE BUSY:
			// PREEMPT WHEN THE SEAT MOVED AND THE WAKE MAY CUT, IDLE OTHERWISE.
			if (seat_task(p, tctx, dst_cpu, cpu, dst_dsq, sl, dl, wake_cuts(tctx),
				      dst_cpu != cpu && wake_cuts(tctx)
					      ? SCX_KICK_PREEMPT : SCX_KICK_IDLE, 0, now) != SEAT_CUT &&
			    warm)
				pair_warm_ns[cpu_slot((u32)dst_cpu)] = now;
		}

		if (tctx) {
			tctx->dispatch_path = 0;
		}

		if (s) {
			s->nr_idle_hits += 1;
			s->nr_dispatches += 1;
			cross_domain_bump(s, XDOM_SEL_DFL, tctx ? tctx->last_cpu : -1, dst_cpu);
			if (dst_cpu != cpu)
				s->nr_spill_kick_preempt += 1;
		}
	} else if (tctx && wake && (wake_flags & SCX_WAKE_SYNC) &&
		   !tctx->fanout_wake &&
		   wake_by_task() && waker_cpu != tctx->last_cpu &&
		   seat_ok(tctx->last_cpu) && seat_ok(waker_cpu) &&
		   bpf_cpumask_test_cpu(waker_cpu, p->cpus_ptr)) {
		// NO CPU IS IDLE, SO A SYNC WAKE A TASK ISSUED WAITS ON A BUSY SEAT, AND
		// THE SEAT IS PRICED FROM BOTH ENDS OF ITS MESSAGE: ITS OWN, WHERE IT PAYS
		// THE MESSAGE'S REFILL, OR ITS WAKER'S, WHERE IT PAYS ITS OWN, WHICHEVER
		// COSTS LESS (GROUPER, arXiv:2609.14123). ONE WAKEE A RUN TAKES THE
		// WAKER'S SEAT, AS A FAN-OUT HANDS THE CALLER'S CORE TO ONE BRANCH THERE;
		// IT WAITS IN ORDER, CUTS NO ONE AND SENDS ONLY THE IDLE KICK. SEATED AT
		// ITS OWN CPU WHATEVER ITS WAKER'S, fork-thread's WAKEE RAN ON ITS
		// WAKER'S CPU ON 9.6 PERCENT OF ITS WAKES, AND THAT CPU WAS ITS OWN LAST
		// ONE ON 8.8, THE ODDS OF ANY ONE CPU OF TWELVE, AGAINST EEVDF's 58.6 AND
		// 49.9.
		u32 wslot = cpu_slot((u32)waker_cpu);
		if (handed_run_ns[wslot] != run_start_ns[wslot]) {
			s32 home = tctx->last_cpu;
			u64 now = bpf_ktime_get_ns();
			u64 there = seat_wait(waker_cpu, p, now, s) +
				    move_price(waker_cpu, move_class(home, waker_cpu));
			u64 here = seat_wait(home, p, now, s) +
				   move_price(home, move_class(waker_cpu, home));
			if (there < here) {
				struct tuning_knobs *knobs = get_knobs();
				handed_run_ns[wslot] = run_start_ns[wslot];
				seat_task(p, tctx, waker_cpu, -1, (u64)waker_cpu,
					  task_slice(tctx, knobs),
					  task_deadline(tctx, now), false,
					  SCX_KICK_IDLE, 0, now);
				tctx->dispatch_path = 1;
				if (s) {
					s->nr_dispatches += 1;
					s->nr_soft_kicks += 1;
					cross_domain_bump(s, XDOM_SEL_SYNC, home,
							  waker_cpu);
				}
				return waker_cpu;
			}
		}
	}

	return dst_cpu;
}

// ENQUEUE: FOUR-TIER PLACEMENT, NO CLASS INPUT AT ANY TIER
// TIER 1: IDLE CPU BY THE WALK OVER ITS L3 -> THAT CPU'S PER-CPU DSQ + KICK
// TIER 0: WARM-STAY WHEN THE WALK MISSES -- A HOME NO DEARER THAN LEAVING
//         KEEPS THE TASK -- THEN THE NODE-WIDE IDLE PICK FOR TIER 1
// TIER 2: WARM ANCHOR, WAKES AND HANDOFF PARTNERS -> THE last_cpu SEAT +
//         PRICED KICK; A FAN-OUT WAKE TAKES A SPENT SEAT + PREEMPT
// TIER 3: THE TASK'S OWN CPU -> A PLAIN REQUEUE ON ITS LANE, A WAKE ON ITS
//         SEAT, + PRICED KICK
// AHEAD OF THE TIERS A CUT'S WAKEE PREEMPTED BY ITS OWN CUT'S KICK GOES BACK
// TO THE HEAD OF ITS LOCAL DSQ, AND AT TIER 3 A RESIDENT A CUT DISPLACED
// RESUMES AT THE HEAD OF ITS LANE.
void BPF_STRUCT_OPS(panda_enqueue, struct task_struct *p,
		    u64 enq_flags)
{
	// THE TASK'S CPU CANNOT MOVE WHILE enqueue HOLDS ITS rq, SO IT IS READ
	// ONCE; TIER 3 READ IT TWICE MORE. ITS NODE FEEDS ONLY THE TWO NODE-WIDE
	// PICKS AND IS READ AT THE FIRST, WHICH EVERY PATH TO THE SECOND PASSES,
	// SO A TIER 0 HOLD AND A TIER 1 WALK HIT DO NOT PAY FOR IT.
	s32 tcpu = scx_bpf_task_cpu(p);
	s32 node = 0;
	// THE STATISTICS ARE LOOKED UP ONCE, AND THE POINTER IS HANDED TO THE HOLD
	// AND THE SEAT'S PRICE. THE CPU RUNNING THIS enqueue IS READ ONCE, AND
	// own_rq SAYS THE TASK IS ENQUEUED ON THAT CPU's OWN rq.
	struct panda_stats *s = get_stats();
	s32 here = (s32)bpf_get_smp_processor_id();
	bool own_rq = tcpu == here;

	// THE TASK A HIGHER CLASS PREEMPTED, HANDED BACK BY cpu_release's
	// RE-ENQUEUE BESIDE WHAT STOOD BEHIND IT. IT IS current INSIDE THE RELEASE,
	// THE KERNEL HAD LEFT IT AT ITS CPU'S HEAD WITH ITS SLICE, AND IT GOES BACK
	// THERE AS IT WAS: A SLICE OF 0 KEEPS WHAT IT HAS LEFT. THE PROGRAM THAT
	// RUNS THE RELEASE HOLDS current's MIGRATION OFF, SO THE KERNEL READ THIS
	// TASK AS MIGRATION-DISABLED, PASSED enqueue BY AND REFILLED IT WITH THE
	// DEFAULT SLICE AT THE DSQ'S TAIL: EVERY ONE OF A STEAM DECK'S
	// ENQ_SKIP_MIGRATION_DISABLED AND REFILL_SLICE_DFL, 92 A SECOND EACH.
	if ((enq_flags & SCX_ENQ_REENQ) && p == bpf_get_current_task_btf()) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, 0, enq_flags | SCX_ENQ_HEAD);
		if (s)
			s->nr_enq_requeue += 1;
		return;
	}

	struct task_ctx *tctx = lookup_task_ctx(p);
	// A HAND-OFF THAT NEVER RAN COMES BACK HERE, AND ITS WAIT FROM NOW IS NO
	// IDLE WAKE'S. seat_task MARKS IT AGAIN IF THIS SEAT IS ONE.
	if (tctx)
		tctx->woke_idle = 0;

	struct tuning_knobs *knobs = get_knobs();
	u64 sl = tctx ? task_slice(tctx, knobs) : 1000000;
	u64 dl;

	// CLASSIFY: WAKEUP VS RE-ENQUEUE
	bool is_wakeup = tctx && !tctx->ran_since_wake;

	// A CUT'S WAKEE, PREEMPTED BY ITS OWN CUT'S KICK (CUT_SELF_KICK_NS) WHILE A
	// TASK STOOD ON THE LOCAL DSQ, SO THAT THE KERNEL NEVER ASKED dispatch, GOES
	// BACK TO THE HEAD OF THIS CPU'S LOCAL DSQ AND RUNS NEXT. THE TASK'S STAMP IS
	// THE FILTER AND IS SPENT BY ONE enqueue; THE SEAT'S LINE IS READ ONLY FOR
	// A TASK THAT CARRIES ONE.
	if (tctx && tctx->cut_at) {
		u64 cut_at = tctx->cut_at;
		tctx->cut_at = 0;
		if (!is_wakeup && (u32)tcpu < nr_cpu_ids &&
		    pcpu_qclock[cpu_slot((u32)tcpu)].cut_pid == p->pid &&
		    bpf_ktime_get_ns() - cut_at < CUT_SELF_KICK_NS) {
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, sl,
					   enq_flags | SCX_ENQ_HEAD);
			if (s) {
				s->nr_cut_reseat += 1;
				s->nr_enq_requeue += 1;
			}
			return;
		}
	}

	// THE PAIR LEDGER, ADVANCED BY THIS WAKE'S WAKER.
	// SCX_OPS_ALLOW_QUEUED_WAKEUP IS ON, SO A WAKE THE KERNEL QUEUES ON THE
	// WAKEE'S CPU (ACROSS AN LLC, OR ONTO AN IDLE CPU) RUNS THIS THERE, WHERE
	// current IS THAT CPU'S TASK. THE WAKER IS READ FROM select_cpu's STAMP. A
	// WAKE THAT SKIPPED select_cpu (ONE ALLOWED CPU, MIGRATION DISABLED) HAS NO
	// STAMP AND READS current: THE WAKER WHEN THE WAKE WAS NOT QUEUED, THE IDLE
	// TASK (pid 0, WHICH THE LEDGER IGNORES) OR THE RESIDENT WHEN IT WAS, AS AN
	// IRQ WAKE ALREADY READS THE TASK IT INTERRUPTED.
	// SUCH A WAKE IS STAMPED HERE, WHERE IT IS FIRST SEEN: ITS WAKER AS current
	// READS, AND WHETHER THAT NAMES ONE THAT STAYS, WHICH seat_cut THEN LEAVES ITS
	// SEAT. IT MAY FOR A USER TASK'S WAKEUP ENQUEUED BY THE TASK THAT ISSUED IT. IT
	// DOES NOT FOR A KERNEL THREAD, BOUND TO ITS CPU TO DO THE KERNEL'S OWN WORK
	// THERE, WHICH KEEPS ITS CUT: WITH THOSE LEFT TO WAIT BEHIND THE TASK THAT WOKE
	// THEM fork-thread READ 6 PERCENT MORE SWITCHES AND 25 PERCENT MORE MIGRATIONS.
	// NOR FOR A FORK, NOR INSIDE A HARD INTERRUPT, WHICH IS A TIMER'S WAKE OR ONE
	// THE KERNEL QUEUED AND DELIVERS BY IPI, NOR WHILE A SOFTIRQ IS SERVED, NOR FOR
	// A QUEUED WAKE THE IDLE LOOP DELIVERS: ITS current IS pid 0, WHICH seat_cut
	// READS AS NO WAKER. THE LEDGER TAKES current AS IT DID.
	if (tctx && is_wakeup) {
		if (!tctx->wake_waker) {
			tctx->wake_waker = (u32)bpf_get_current_task_btf()->pid + 1;
			tctx->waker_stays = (enq_flags & SCX_ENQ_WAKEUP) &&
					    !(p->flags & PF_KTHREAD) &&
					    wake_by_task() && waker_staying() &&
					    !wake_answers(p);
		}
		update_pair_ledger(tctx, (s32)(tctx->wake_waker - 1));
	}

	// A MIGRATION-DISABLED TASK RUNS ON ITS OWN CPU AND NO OTHER, WHATEVER ITS
	// MASK STILL READS: THE KERNEL NARROWS cpus_ptr ONLY AS THE TASK SWITCHES
	// OUT, AFTER THIS enqueue. A REMOTE LOCAL DSQ FOR ONE EJECTS THE SCHEDULER
	// AND ANOTHER CPU'S SEAT IS A QUEUE NO CPU MAY TAKE IT FROM, SO IT PASSES
	// EVERY TIER THAT NAMES A CPU AND TAKES THE LAST, ITS OWN. THE KERNEL HANDS
	// THESE TASKS TO enqueue BECAUSE SCX_OPS_ENQ_MIGRATION_DISABLED IS SET;
	// WITHOUT THE FLAG IT PUT THEM ON THE LOCAL DSQ WITH ITS DEFAULT SLICE,
	// AHEAD OF EVERY WAITER AND OUTSIDE EVERY CLOCK.
	if (is_migration_disabled(p))
		goto own_cpu;

	// TIER 1: IDLE CPU -> THAT CPU'S PER-CPU DSQ + KICK. PLACEMENT IS THE WALK
	// OVER last_cpu's L3, NEAREST FIRST, WITH NO CLASS GATE IN FRONT OF IT, SO
	// THE BIAS IS EXPRESSED BY *WHICH* IDLE CPU WINS. THE NODE-WIDE
	// pick_idle_cpu BELOW IS THE FALLBACK WHEN THE WALK MISSES: THE REST OF THE
	// MACHINE, ASKED ONLY WHEN THE TASK'S OWN L3 HAS NO IDLE CPU (AFFINITY
	// TAILOR, arXiv:2604.27915).
	s32 cpu = -1;
	if (tctx)
		cpu = find_idle_by_affinity(tctx->last_cpu, p->cpus_ptr, false,
					    (u64)-1, -1);
	if (cpu < 0) {
		// TIER 0 -- WARM-STAY, REACHED ONLY WHEN THE WALK FOUND NO IDLE CPU. A
		// HOME WHOSE WAIT COSTS NO MORE THAN LEAVING KEEPS THE TASK, THE DUAL
		// OF THE DISPATCH STEAL'S PRICE, SEATED DIRECTLY ON ITS PER-CPU DSQ:
		// A LOW-SOJOURN HOME DRAINS FAST EVEN WHEN DEEP. THE SEAT MAY BE
		// BUSY, SO THE KICK IS PRICED RATHER THAN ASSUMED IDLE. THIS IS WHERE
		// select_cpu's HOLD LANDS. IT PRECEDES THE NODE-WIDE IDLE PICK, WHICH
		// IGNORES DISTANCE. A WAKE THAT MAY NOT CUT IS HELD BY THE SAME PRICE
		// AND QUEUED WITHOUT ONE.
		{
			s32 hold = warm_seat_pick(p, tctx, knobs, is_wakeup, -1, NULL, s);
			if (hold >= 0) {
				// ONE CLOCK STAMPS THE WAIT BASE, THE PAIR-WARM MARK AND THE ARRIVAL.
				// ONLY THE KICK PRICE, WHICH KEEPS ITS OWN READ, AND THE INSERT
				// STAND BETWEEN THE FIRST STAMP AND THE LAST.
				u64 hnow = bpf_ktime_get_ns();
				u64 hdl = task_deadline(tctx, hnow);
				// ASK THE SEAT, NOT THE TASK. AN IDLE ANCHOR IS WOKEN BY
				// SCX_KICK_IDLE; ONLY A BUSY ONE NEEDS THE PREEMPT.
				// THE SEAT TEST ALONE IS NOT ENOUGH ON THE REQUEUE ARM, WHICH
				// IS WHY THIS IS PRICED. THE REQUEUE ANCHOR IS last_cpu AND
				// stopping() SET IT TO THE CPU NOW EXECUTING THIS ENQUEUE, SO
				// THE SEAT IS OCCUPIED BY THE TASK BEING SEATED AND THE
				// OCCUPANCY TEST IS A CONSTANT HERE. requeue_kick_flag ASKS
				// WHAT THE TASK IS OWED INSTEAD, AND A TASK THAT JUST RAN IS
				// OWED NOTHING.
				u64 hold_kick = requeue_kick_flag(tctx, hold, is_wakeup, false,
								  here, own_rq, hnow);
				enum seat_how hold_how = seat_task(p, tctx, hold, -1, (u64)hold,
								   sl, hdl,
								   is_wakeup && wake_cuts(tctx),
								   hold_kick, enq_flags, hnow);
				// PAIR-WARM MARKER: A HANDOFF PARTNER THAT TOOK ITS WARM SEAT
				// UNCUT, FOR THE STEP-1 PAIR-SPLIT PRICE, AS AT THE PICK's
				// CALLERS. A PLAIN WAKE OR REQUEUE HELD AT ITS HOME IS NO PAIR,
				// AND A CUT WAITS ON THE LOCAL DSQ, NOT ON THE SEAT's QUEUE.
				if (is_handoff_partner(tctx) && hold_how != SEAT_CUT)
					pair_warm_ns[cpu_slot((u32)hold)] = hnow;
				hold_kick = kick_issued(hold_how, hold_kick);
				tctx->dispatch_path = 1;
				if (s) {
					s->nr_shared += 1;
					s->nr_dispatches += 1;
					// COUNT THE KICK BY WHAT WAS ISSUED. A TRUTHFUL HARD
					// COUNT IS WHAT LETS A STORM LOG DISTINGUISH A REAL IPI
					// STORM FROM IDLE RE-ENQUEUE CHURN.
					if (hold_kick == SCX_KICK_PREEMPT)
						s->nr_hard_kicks += 1;
					else if (hold_kick != KICK_NONE)
						s->nr_soft_kicks += 1;
					else
						s->nr_kick_declined += 1;
					if (is_wakeup)
						s->nr_enq_wakeup += 1;
					else
						s->nr_enq_requeue += 1;
				}
				return;
			}
		}
		node = __COMPAT_scx_bpf_cpu_node(tcpu);
		if (node < 0 || (u32)node >= nr_nodes)
			node = 0;
		cpu = __COMPAT_scx_bpf_pick_idle_cpu_node(p->cpus_ptr, node, 0);
	}
	if (cpu >= 0 && (u64)cpu < nr_cpu_ids) {
		// SEAT THE WAKEE ON THAT CPU'S OWN PER-CPU DSQ AND KICK IT. KICK ==
		// DRAIN IDENTITY -- THE KICKED CPU IS THE ONE THAT DISPATCHES IT.
		// STEP 1's STEAL STILL RELIEVES THE SEAT IF IT AGES PAST ITS MOVE'S
		// PRICE.
		u64 tier1_dsq = (u64)cpu;
		u64 now = bpf_ktime_get_ns();
		dl = tctx ? task_deadline(tctx, now) : now;

		// KICK BY THE TARGET'S STATE, NOT BY THE TASK'S CLASS. `cpu` CAME FROM
		// AN IDLE PICK; IF IT IS STILL IDLE SCX_KICK_IDLE WAKES IT, AND IF IT
		// WENT BUSY IN BETWEEN ONLY A PREEMPT REACHES IT. SCX_KICK_IDLE IS A
		// DOCUMENTED NO-OP ON A BUSY CPU, SO A TASK LANDING ON A TICKLESS-IDLE
		// CORE WOULD STRAND WITH NO TICK BEHIND IT TO RESCUE THE MISS.
		// requeue_kick_flag PRICES IT: A WAKEUP TAKES THE PREEMPT WHEN
		// wake_cuts SAYS IT MAY, A REQUEUE BUYS IT WITH ITS OWN wait_since
		// CLAIM. A REFUSED WAKE ON A SEAT THAT WENT BUSY HAS THAT SEAT'S
		// TICK BEHIND IT, SO IT WAITS RATHER THAN STRANDS.
		// THE PRICE BOUNDS WHEN THE REQUEUE PREEMPT FIRES, NEVER WHETHER: A
		// REQUEUE THAT NEVER PREEMPTS WAITS ON THE TICK ALONE.
		u64 kick_flag = requeue_kick_flag(tctx, cpu, is_wakeup, false,
							  here, own_rq, now);
		kick_flag = kick_issued(
			seat_task(p, tctx, cpu, cpu, tier1_dsq, sl, dl,
				  is_wakeup && wake_cuts(tctx), kick_flag,
				  enq_flags, now), kick_flag);

		if (tctx) {
			tctx->dispatch_path = 0;
		}

		if (s) {
			s->nr_shared += 1;
			s->nr_dispatches += 1;
			// COUNT BY THE FLAG ACTUALLY ISSUED.
			if (kick_flag == SCX_KICK_PREEMPT)
				s->nr_hard_kicks += 1;
			else if (kick_flag != KICK_NONE)
				s->nr_soft_kicks += 1;
			else
				s->nr_kick_declined += 1;
			cross_domain_bump(s, XDOM_ENQ_T1, tctx ? tctx->last_cpu : -1, cpu);
			if (is_wakeup)
				s->nr_enq_wakeup += 1;
			else
				s->nr_enq_requeue += 1;
		}
		return;
	}

	// TIER 2: WARM-ANCHOR -- THE TASK'S OWN last_cpu PER-CPU DSQ + KICK.
	// A TASK IS SEATED ON THE CORE IT LAST RAN ON, NOT AN ARBITRARY NODE-WIDE
	// PICK, WHATEVER THAT SEAT'S WAIT (pick_pcpu_dsq). dispatch STEP 0 DRAINS
	// IT WHEN last_cpu NEXT DISPATCHES, AND STEP 1's STEAL MOVES ITS HEAD ONCE
	// THE HEAD HAS WAITED ITS MOVE'S PRICE.
	//
	// THE CLASS TEST ADMITS WAKES AND HANDOFF PARTNERS ONLY. A WAKE THAT MAY NOT
	// CUT IS SEATED HERE LIKE ANY OTHER AND WAITS IN ORDER; A PLAIN REQUEUE
	// FALLS PAST THIS TIER TO TIER 3, ITS OWN CPU'S LANE.
	if (tctx && (is_wakeup || is_handoff_partner(tctx))) {
		// WARM-ANCHOR: THE WAKEE'S OWN LAST CORE, ITS PER-CPU DSQ.
		cpu = seat_ok(tctx->last_cpu)
		    ? tctx->last_cpu
		    : __COMPAT_scx_bpf_pick_any_cpu_node(p->cpus_ptr, node, 0);
		if (seat_ok(cpu)) {
			// A FAN-OUT WAKE THAT REACHES THIS TIER FOUND NO CPU IDLE ON THE
			// NODE. QUEUED ON ITS WARM SEAT IT WAITS OUT A WORKER'S STINT OR
			// THE BAND WHILE A SEAT BESIDE IT HOLDS A RESIDENT THAT HAS HAD
			// ITS FIRST TARGET AND NO HEAD. IT TAKES THAT SEAT'S QUEUE AND
			// PREEMPTS (spent_seat); WITH NONE IT IS SEATED AS BEFORE.
			if (is_wakeup && tctx->fanout_wake && !is_migration_disabled(p)) {
				u64 fnow = bpf_ktime_get_ns();
				s32 spent = spent_seat(p, cpu,
						       tctx->wake_waker ? tctx->wake_waker - 1 : 0,
						       fnow);
				if (spent >= 0) {
					dl = task_deadline(tctx, fnow);
					// IT TAKES THE SEAT'S QUEUE, WHICH seat_spent FOUND EMPTY,
					// AND THE KICK SENDS THE RESIDENT OFF: NOT THE LOCAL DSQ,
					// WHERE A CUT ARRIVING NEXT QUEUES BEHIND IT AND NO THIEF
					// OR CLOCK REACHES IT. MEASURED: ON THE LOCAL DSQ
					// CONTENDED READ 422 FPS AND ITS 0.1% LOW 222, ON THE
					// SEAT'S QUEUE 425 AND 260.
					seat_task(p, tctx, spent, -1, (u64)spent, sl, dl,
						  false, SCX_KICK_PREEMPT, enq_flags, fnow);
					tctx->dispatch_path = 1;
					if (s) {
						s->nr_shared += 1;
						s->nr_dispatches += 1;
						s->nr_hard_kicks += 1;
						s->nr_enq_wakeup += 1;
					}
					return;
				}
			}
			s32 t2_cpu;
			bool warm;
			u64 tier2_dsq = pick_pcpu_dsq(p, cpu, p->cpus_ptr, is_handoff_partner(tctx), false, bpf_ktime_get_ns(), &t2_cpu, &warm, s);

			u64 now = bpf_ktime_get_ns();
			dl = task_deadline(tctx, now);

			// THE KICK GOES TO t2_cpu, NOT `cpu` -- THEY DIFFER WHERE `cpu`
			// IS OUTSIDE THE TASK'S MASK, AND THE HELPER TESTS THE SEAT THAT
			// WILL ACTUALLY HOLD THE TASK.
			u64 kick_flag = requeue_kick_flag(tctx, t2_cpu, is_wakeup, false,
								  here, own_rq, now);
			enum seat_how t2_how = seat_task(p, tctx, t2_cpu, -1, tier2_dsq, sl, dl,
							 is_wakeup && wake_cuts(tctx),
							 kick_flag, enq_flags, now);
			if (warm && t2_how != SEAT_CUT)
				pair_warm_ns[cpu_slot((u32)t2_cpu)] = now;
			kick_flag = kick_issued(t2_how, kick_flag);
			tctx->dispatch_path = 1;

			if (s) {
				s->nr_shared += 1;
				s->nr_dispatches += 1;
				// COUNT BY THE FLAG ACTUALLY ISSUED.
				if (kick_flag == SCX_KICK_PREEMPT)
					s->nr_hard_kicks += 1;
				else if (kick_flag != KICK_NONE)
					s->nr_soft_kicks += 1;
				else
					s->nr_kick_declined += 1;
				if (is_wakeup)
					s->nr_enq_wakeup += 1;
				else
					s->nr_enq_requeue += 1;
			}
			return;
		}
	}

	// A BURST'S WAKER PASSED OVER ON ITS CPU MOVES RATHER THAN WAIT OUT THE
	// WORK THAT TAKES IT (burst_hop).
	if (tctx && !is_wakeup && !(p->flags & PF_KTHREAD) && burst_waker(tctx) &&
	    own_rq) {
		bool hop_cut = false;
		s32 hop = burst_hop(p, tctx, tcpu, enq_flags, &hop_cut);
		if (hop >= 0) {
			tctx->dispatch_path = 1;
			if (s) {
				s->nr_shared += 1;
				s->nr_dispatches += 1;
				if (hop_cut)
					s->nr_hard_kicks += 1;
				else
					s->nr_soft_kicks += 1;
				s->nr_enq_requeue += 1;
			}
			return;
		}
	}

	// TIER 3: THE TASK'S OWN CPU. A PLAIN REQUEUE TAKES THAT CPU'S LANE, A WAKE
	// WITH NO WARM CPU TO ANCHOR ON ITS SEAT, EACH OLDEST-FIRST. A REQUEUED TASK
	// WAS PASSED OVER OR CUT, NOT MOVED, SO IT RESUMES WHERE ITS CACHE IS, AS
	// UNDER EEVDF, AND A MIGRATION-DISABLED TASK WAITS ON THE ONE CPU IT MAY
	// LEAVE FROM. ON THE LANE IT WAITS BEHIND NO WAKE AND NO WAKE BEHIND IT:
	// dispatch() SERVES THE SEAT FIRST UNTIL THE LANE HAS WAITED PAST THE LIVE
	// TARGET. A CPU THAT RUNS DRY TAKES IT BY THE STEAL, AND THE TICK AND THE
	// SWEEP BOUND ITS WAIT. THE KICK IS PRICED AS AT EVERY OTHER TIER: A REQUEUE
	// ON THE CPU RUNNING THIS enqueue IS SILENT, SINCE THIS CPU REACHES
	// dispatch() ON ITS OWN.
own_cpu: ;
	s32 t3_cpu = allowed_seat(p, tcpu);
	u64 t3_dsq = is_wakeup ? (u64)t3_cpu : lane_dsq((u32)t3_cpu);
	u64 now = bpf_ktime_get_ns();
	dl = tctx ? task_deadline(tctx, now) : now;
	// A RESIDENT DISPLACED BY A CUT RESUMES FROM THE HEAD OF ITS LANE. A CUT PUTS
	// ITS WAKE ON THE SEAT'S LOCAL DSQ AND KICKS, AND THE RESIDENT, TAKEN OFF
	// WITH ITS WORK LEFT, WENT TO THE BACK OF ITS LANE BEHIND EVERY REQUEUE THAT
	// HAS HAD ITS RUN: PipeWire's DATA LOOP, CUT A THOUSAND TIMES A PASS UNDER A
	// FORK STORM, WAITED 11 ms EACH TIME AND MISSED A FIFTH OF ITS PERIODS AT 2
	// CPUs WHERE EEVDF MISSED NONE. A REQUEUE WITHIN ONE LIVE TARGET OF A CUT
	// ONTO ITS SEAT (cut_ns, THE STAMP THE CUT WRITES) IS THAT RESIDENT, AND IT
	// TAKES THE LANE'S HEAD: EVERY CUT STILL RUNS AHEAD OF IT, THE SEAT IS JUDGED
	// AGAINST THE LANE AS BEFORE, AND WHEN THE LANE IS NEXT SERVED IT IS THE
	// TASK THAT WAS INTERRUPTED THAT RUNS ON, NOT ONE THAT HAS HAD ITS RUN.
	// BOUNDED BY ONE LIVE TARGET OF SERVICE SINCE THE WAKE.
	// THE CUT IS READ FROM ITS STAMP AND NOT FROM THE LOCAL DSQ: dispatch RUNS
	// BEFORE THE RESIDENT IS REQUEUED, SO THE LOCAL DSQ HOLDS A SUCCESSOR AT
	// NEARLY EVERY REQUEUE, AND RESUMING ON THAT RESUMED EVERY TASK THE TICK OR
	// THE SWEEP TOOK OFF FOR A WAITER, AHEAD OF THE WAITER: fork-thread READ
	// 9.4M RESUMES AND A WALL 5 PERCENT LONGER. IT STANDS AT THE LAST TIER
	// BECAUSE AN IDLE CPU COMES FIRST, AND ON THE LANE BECAUSE ON THE LOCAL DSQ
	// IT STOOD AHEAD OF LATER CUTS AND TOOK A THIRD OF frame's CONTENDED 1% LOW.
	// IT IS KEPT OUT OF THE LANE'S CLOCK AND ON THE LANE'S OWN RECORD OF ITS
	// HEAD (resumed_n, resumed_since).
	if (tctx && !is_wakeup && t3_cpu == tcpu && own_rq &&
	    tctx->wake_svc_ns < codel_target_ns && (u64)tcpu < nr_cpu_ids &&
	    now >= pcpu_qclock[cpu_slot((u32)tcpu)].cut_ns &&
	    now - pcpu_qclock[cpu_slot((u32)tcpu)].cut_ns < codel_target_ns) {
		u32 rslot = cpu_slot((u32)tcpu);
		struct queue_clock *rq = &lane_qclock[rslot];
		qclock_depart(tctx, now, false);
		scx_bpf_dsq_insert_vtime(p, t3_dsq, sl, 1, enq_flags);
		if (__sync_fetch_and_add(&rq->resumed_n, 1) == 0)
			rq->resumed_since = now;
		tctx->resumed = (u16)(rslot + 1);
		tctx->dispatch_path = 2;
		if (s) {
			s->nr_shared += 1;
			s->nr_kick_declined += 1;
			s->nr_enq_requeue += 1;
		}
		return;
	}
	u64 kick_flag = requeue_kick_flag(tctx, t3_cpu, is_wakeup, !is_wakeup,
						  here, own_rq, now);
	kick_flag = kick_issued(
		seat_task(p, tctx, t3_cpu, -1, t3_dsq, sl, dl,
			  is_wakeup && wake_cuts(tctx), kick_flag,
			  enq_flags, now), kick_flag);

	if (tctx)
		tctx->dispatch_path = is_wakeup ? 1 : 2;

	if (s) {
		s->nr_shared += 1;
		// COUNT THE KICK BY WHAT WAS ISSUED, NOT BY WHAT THE TASK IS.
		if (kick_flag == SCX_KICK_PREEMPT)
			s->nr_hard_kicks += 1;
		else if (kick_flag != KICK_NONE)
			s->nr_soft_kicks += 1;
		else
			s->nr_kick_declined += 1;
		if (is_wakeup)
			s->nr_enq_wakeup += 1;
		else
			s->nr_enq_requeue += 1;
	}
}

// THE BAND A RESIDENT ANSWERS TO: THE OSCILLATOR'S FLOOR, NOT THE LIVE
// TARGET. MEASURED ON FRAME CONTENDED AT N=3: AT THE TARGET THE 1% LOW READ
// 287 AND THE 0.1% LOW 248; AT THE FLOOR, WITH THE RESIDENT TERM IN
// seat_wait CAPPED AT THE SAME BAND, 297 AND 254, STUTTERS ZERO, HEAVY HELD.
// A FAN-OUT WAKE QUEUED BEHIND A HOG IS SERVED AT THE FLOOR; THE PACE, THE
// TARGET EVERY OTHER SITE PRICES AGAINST, AND lag_cap_ns ARE UNCHANGED. THE
// TARGET PINNED TO THE FLOOR AT EVERY SITE WAS MEASURED AND LOST THE TAIL.
static __always_inline u64 sweep_band_ns(void)
{
	return codel_target_floor_ns;
}

// THE PACE OF THE SWEEP'S ACT ON ONE QUEUE: CoDel's CONTROL LAW SCHEDULES THE
// NEXT ACT AT pace / sqrt(acts). THE PACE STAYS THE LIVE TARGET; PACING AT
// THE FLOOR, WITH THE WINDOW STEPPING EVERY 131 us, WAS MEASURED AND MOVED
// NEITHER THE AVERAGE NOR THE WAKE TAIL.
static __always_inline u64 sweep_pace_ns(void)
{
	return codel_target_ns;
}

// A RESIDENT STILL OWED ITS FIRST TARGET: IT HAS RUN UNDER codel_target_ns
// SINCE IT TOOK THE CPU, SO IT HAS NOT YET HAD WHAT THE CLOCK PROMISES ANY TASK
// BEFORE IT IS JUDGED. PREEMPTED THERE IT REQUEUES WITH ITS WORK LEFT, AND ONE
// THAT WOULD HAVE BLOCKED IN A FEW MICROSECONDS PAYS A SWITCH AND ITS CACHE FOR
// NOTHING. A STAMP AHEAD OF now IS A RUN THAT JUST BEGAN.
static __always_inline bool resident_owed(u32 cpu, u64 now)
{
	u64 start = run_start_ns[cpu_slot(cpu)];
	return start > now || now - start < codel_target_ns;
}

// UNIFIED SOJOURN BOUND SWEEP -- THE BACKSTOP UNDER THE TICK TOWER, NEVER
// ITS REPLACEMENT. ANY CPU WHOSE PER-CPU DSQ HEAD HAS WAITED >= lag_cap_ns
// GETS A PREEMPT KICK, NO EXEMPTION. IT RUNS FROM DISPATCH ON EVERY CPU,
// SO A CPU WALLED OFF BY A NON-YIELDING RESIDENT IS RESCUED BY ANY OTHER
// CPU's DISPATCH -- OFF THE HELD CPU's OWN TICK, SO NO_HZ_FULL CANNOT
// SUPPRESS IT. THIS IS THE FREEZE FIX: THE TICK'S NET AND BAND ARE THE FAST
// PATH, THIS IS THE TICK-INDEPENDENT GUARANTEE BENEATH IT. ROTATING BUDGET
// WINDOWS: O(1) PER DISPATCH. THE WINDOW STARTS AT THE CLOCK'S NUMBER PLUS
// THIS CPU'S WINDOW'S OFFSET, sweep_win_count WINDOWS ROUND THE MACHINE, SO NO
// SEAT IS OUT OF EVERY WINDOW FOR LONGER THAN lag_cap_ns AT ANY WIDTH.
// UNCONDITIONAL AT DISPATCH ENTRY -- MEASURED: GATED ON A STEP-0 MISS, EVERY
// CPU's STEP 0 KEEPS HITTING UNDER SATURATION AND THE ENFORCER GOES DORMANT
// SYSTEM-WIDE. DO NOT REORDER.
// A SWEPT CPU THAT HAS GONE OFFLINE IS NOT KICKED: IT DISPATCHES NOTHING. WHAT
// WAS SEATED ON IT BEFORE IT WENT DOWN IS TAKEN HERE INSTEAD, ITS SEAT THEN ITS
// LANE, ONE TASK A DISPATCH, AND THE SWEEP RETURNS TRUE: THIS DISPATCH HAS ITS
// TASK. THE LOADER'S ROWS LIST ONLINE CPUs ONLY, SO NO STEAL WALK REACHES AN
// OFFLINE CPU'S QUEUES, AND ITS OWN DISPATCH MAY NOT TAKE A TASK THAT BELONGS
// TO ANOTHER CPU'S rq ONCE ITS OWN IS OFFLINE. THE ONLINE BYTE IS READ ONLY FOR
// A QUEUE THAT HOLDS WORK.
static __always_inline bool sweep_bound_preempt(u64 now, u32 self)
{
	u32 nr = nr_cpu_ids;
	if (nr == 0)
		return false;
	u32 base = (u32)(now >> 20) + (self % sweep_win_count) * sweep_win_stride;
	#pragma unroll
	for (u32 i = 0; i < BOUND_SWEEP_BUDGET; i++) {
		u32 c = (base + i) % nr;
		if (c == self)
			continue;
		u64 w = queue_wait(&pcpu_qclock[cpu_slot(c)], now);
		struct queue_clock *lq = &lane_qclock[cpu_slot(c)];
		u64 lw = queue_wait(lq, now);
		if ((w | lw) && !cpu_up[cpu_slot(c)]) {
			if (scx_bpf_dsq_move_to_local((u64)c, 0) ||
			    scx_bpf_dsq_move_to_local(lane_dsq(c), 0))
				return true;
			continue;
		}
		// THE SEAT'S STARVATION BOUND, UNPACED: A HEAD THAT HAS WAITED
		// lag_cap_ns IS FORCED IN, WHATEVER ITS RESIDENT IS OWED.
		if (pcpu_kick_owed(c, w, lag_cap_ns, now))
			continue;
		// THE LANE'S STARVATION BOUND, UNPACED LIKE THE SEAT'S: A REQUEUE THAT
		// HAS WAITED lag_cap_ns BEHIND A RESIDENT THAT NEVER YIELDS IS FORCED
		// IN, AND THE KICKED CPU'S AGED-LANE SERVE TAKES IT.
		if (queue_act(lq, lw, lag_cap_ns, 0, now)) {
			scx_bpf_kick_cpu((s32)c, SCX_KICK_PREEMPT);
			continue;
		}
		// THE CLOCK's OWN BOUND, BETWEEN TICKS. A HEAD THAT HAS WAITED PAST
		// THE BAND ON A SEAT WHOSE RESIDENT KEEPS RUNNING WAS RESCUED ONLY BY
		// THAT CPU's TICK, SO EVERY SUCH WAIT ROUNDED UP TO A TICK. THE SEAT's
		// JUDGE PACES THIS ACT (CoDel's CONTROL LAW, PACE ONE TARGET), SO A
		// QUEUE THAT KEEPS STANDING IS ACTED ON FASTER AND FASTER AND ONE
		// THAT DRAINS IS LEFT ALONE. A RESIDENT STILL OWED ITS FIRST TARGET IS
		// NOT PREEMPTED HERE (resident_owed); THE NEXT SWEEP JUDGES THE SEAT
		// AGAIN.
		if (!resident_owed(c, now) &&
			queue_act(&pcpu_qclock[cpu_slot(c)], w, sweep_band_ns(),
				  sweep_pace_ns(), now))
			scx_bpf_kick_cpu((s32)c, SCX_KICK_PREEMPT);
	}
	return false;
}

// STEP 1 STEAL-WALK STATE, CARRIED ACROSS bpf_loop() ITERATIONS.
//
// THE WALK IS bpf_loop() AND NOT A BOUNDED for SO THE VERIFIER CHECKS THE BODY
// ONCE INSTEAD OF ONCE PER CANDIDATE. MAX_AFFINITY_CANDIDATES IS 128 AT COMPILE
// TIME WHILE A BUSY THIEF'S WALK ENDS AT ITS L3's EDGE, AND A VERIFIER THAT
// CANNOT FOLD nr_cpu_ids MUST ASSUME ALL 128. THAT GAP -- NOT THE RUNTIME
// COST -- PUSHED panda_dispatch PAST THE 1M INSTRUCTION CEILING ON THE
// 6.13/6.16/6.18 VERIFIERS. WITH bpf_loop THE COMPILE-TIME BOUND NO LONGER
// CONTRIBUTES DEPTH AT ALL, SO THE BODY CAN GROW AND THE CEILING CAN RISE
// WITHOUT REOPENING THIS.
struct steal_scan_ctx {
	u64 now;
	u32 base;
	u32 my_cpu;
	u32 dom;
	s32 best_peer;
	bool would_idle;
	bool lanes;
	bool rescue;
};

// ONE CANDIDATE OF THE RANK'S STEAL WALK. RETURN 1 STOPS THE WALK, RETURN 0
// ADVANCES IT.
static int steal_scan_step(u32 i, void *ctx_)
{
	struct steal_scan_ctx *c = ctx_;

		u32 key = c->base + i;
		u32 *val = bpf_map_lookup_elem(&affinity_rank, &key);
		if (!val || *val == (u32)-1)
			return 1;
		u32 peer = *val;
		if (peer >= nr_cpu_ids)
			return 0;
		// A BUSY THIEF'S WALK ENDS AT ITS L3's EDGE. THE ROW HOLDS THAT L3 AS
		// ITS PREFIX, AND PAST IT ONLY A CPU ABOUT TO IDLE, WHICH GIVES UP NO
		// prev, TAKES A HEAD: A SEAT'S AT ITS MOVE'S PRICE, A LANE'S ONCE THE
		// CLOCK OWES IT.
		if (!c->would_idle && cpu_domain_of((s32)peer) != c->dom)
			return 1;
		// THE PEER QUEUE'S WAIT, ITS SEAT'S OR ITS LANE'S. ZERO MEANS THE QUEUE
		// IS EMPTY, SO SKIP THE REMOTE scx_bpf_dsq_nr_queued TOUCH -- THE COMMON
		// CASE UNDER WAKE-HEAVY LOAD.
		u64 pdsq = c->lanes ? lane_dsq(peer) : (u64)peer;
		struct queue_clock *pq = c->lanes ? &lane_qclock[cpu_slot(peer)]
						  : &pcpu_qclock[cpu_slot(peer)];
		u64 peer_wait = queue_wait(pq, c->now);
		// A LANE WITH A RESUMED TASK AT ITS HEAD IS PRICED ON THAT TASK'S OWN
		// WAIT, SINCE IT IS THE ONE THE MOVE WOULD TAKE. PRICED ON THE LANE'S
		// CLOCK, WHICH READS THE OLDER WORK BEHIND IT, A TASK CUT MICROSECONDS
		// AGO WAS TAKEN OFF ITS CPU AT ONCE: fork-thread READ 3.1M STEALS
		// AGAINST 0.6M AND A WALL 8 PERCENT LONGER.
		if (c->lanes && pq->resumed_n)
			peer_wait = lane_resumed_wait(pq, c->now);
		if (peer_wait == 0)
			return 0;
		s32 nq = scx_bpf_dsq_nr_queued(pdsq);
		if (nq > 0) {
			// A LONE HEAD THIS CPU MAY NOT RUN IS PASSED, NEITHER PRICED, TRIED
			// NOR MARKED FOR THE SECOND LOOK. THE KERNEL'S MOVE SKIPS A TASK
			// WHOSE MASK EXCLUDES THE THIEF FOR THE NEXT ONE BEHIND IT, SO WITH
			// NONE BEHIND IT THE MOVE TAKES THE PEER QUEUE'S LOCK AND FAILS: A
			// PINNED TASK'S WAKE THE CUT REFUSES WAITS ON ITS SEAT'S QUEUE, AND
			// ON THE STEAM DECK EVERY THIEF'S WALK TRIED IT, 53 TIMES A SECOND
			// (FINDINGS 12.103). BEFORE 6.19 NO HEAD IS READ AND THE MOVE TRIES
			// IT AS BEFORE.
			if (nq == 1 && bpf_ksym_exists(scx_bpf_dsq_peek)) {
				struct task_struct *lone = scx_bpf_dsq_peek(pdsq);
				if (lone &&
				    !bpf_cpumask_test_cpu(c->my_cpu, lone->cpus_ptr))
					return 0;
			}
			// THE MOVE'S PRICE, AS EVERY PLACEMENT PAYS IT: THE REFILL OF ITS
			// CLASS FROM THE PEER TO THIS CPU. THE HEAD'S AGE IS THE BEST READ
			// OF THE WAIT STILL AHEAD OF IT WHERE IT IS, SO ONCE IT HAS WAITED
			// THE REFILL, STAYING COSTS MORE THAN THE MOVE: A RENT-OR-BUY RULE.
			u32 k = move_class((s32)peer, (s32)c->my_cpu);
			u64 refill = move_price((s32)c->my_cpu, k);
			// PAIR SPLIT: peer RECENTLY SEATED A CONFIRMED PAIR, STAMPED IN
			// pair_warm_ns. TAKING ITS HEAD SPLITS THE PAIR, AND THE FIRST HOP
			// AFTER THE SPLIT PAYS A WAKE WHERE THE PAIR'S OWN CPU TOOK THE
			// HAND-OFF, SO THE MOVE COSTS THAT WAKE AS WELL AS ITS REFILL. A HEAD
			// WHOSE RESIDENT, BY ITS HABIT, HANDS THE CPU BACK SOONER THAN THAT
			// MOVE COSTS IS LEFT, WHATEVER ITS AGE: IT IS THE WAKER ITS WAKEE
			// CUT, WAITING OUT THAT WAKEE'S RUN. PRICED BY ITS AGE ALONE, THE
			// STEAL TOOK IT JUST AHEAD OF THE HAND-BACK: helicoprion's LOADED
			// PAIRS SHARED A CPU ON 28 PERCENT OF THEIR WAKES AGAINST 37, AND
			// TURNED 251K ROUND TRIPS A SECOND AGAINST 285K. HELD FOR THE LIVE
			// TARGET INSTEAD, IT LEFT EVERY HEAD ON SUCH A SEAT, HOGS BEHIND
			// HOGS AS WELL: 3.0M HEADS LEFT AN ITERATION AGAINST 0.2M.
			// A PRICE, NOT A GATE -- STARVATION TRIPS THE LONGER SOJOURN. A PAIR
			// SITS ON A SEAT, SO A LANE OWES NO SPLIT.
			u64 split = 0;
			bool hand_back = false;
			u64 pw = pair_warm_ns[cpu_slot(peer)];
			if (!c->lanes && pw && c->now >= pw && (c->now - pw) < codel_target_ns) {
				u32 ps = cpu_slot(peer);
				u64 expect = run_expect_ns[ps];
				u64 start = run_start_ns[ps];
				u64 ran = c->now > start ? c->now - start : 0;
				split = wake_price((s32)c->my_cpu);
				hand_back = expect > ran && expect - ran <= refill + split;
			}
			// TWO BOUNDS ON ONE AGE, THE PEER QUEUE'S WAIT, WHATEVER THE PEER'S
			// DEPTH. A CPU ABOUT TO IDLE DISPLACES NOTHING, SO IT TAKES A HEAD
			// THAT HAS WAITED ITS MOVE'S REFILL; THE WALK ORDER IS THE DISTANCE.
			// A LONE TASK ON A BUSY PEER BESIDE AN IDLE CPU IS THE
			// SHAPE silica's STORM TAIL WAS MADE OF. A BUSY CPU GIVES UP prev,
			// WHICH THEN WAITS ON ITS LANE FOR THE HEAD'S RUN, SO IT TAKES A
			// HEAD THAT HAS WAITED ITS REFILL AND ITS HABIT, TO ONE LIVE TARGET,
			// WHAT AN OWED REQUEUE WAITS (requeue_kick_flag): A HOG IS TAKEN ONLY
			// WHEN THE CLOCK OWES IT, AND A WAKE THAT RUNS MICROSECONDS ONCE IT
			// HAS WAITED MICROSECONDS. HELD FOR THE TARGET WHATEVER ITS HABIT,
			// A PAIR'S WAKEE BEHIND A HOG THE STARVATION BOUND SERVED WAITED OUT
			// THAT HOG'S WHOLE RUN, 500 TO 670 us EVERY 14 ms ON ipc's 12C PAIRS,
			// AND THEIR p99.9 READ 687 us AGAINST 160 WHERE THE BUSY SMT SIBLING
			// TOOK IT. THE HEAD'S OWN HABIT, AND THE RESIDENT'S REMAINING HABIT
			// ONLY FOR A PAIR'S HAND-BACK: THE STEAL PRICED BY THE RESIDENT'S
			// HABIT AT EVERY HEAD WAS MEASURED AND LOST (FINDINGS 12.7). ONLY A
			// CPU ABOUT TO IDLE WALKS PAST ITS L3, AND A SEAT'S HEAD THERE IS A
			// WAKE PRICED AS ANY MOVE IS, BY ITS CLASS'S MEASURED REFILL. HELD
			// UNTIL THE CLOCK OWED IT, contended's JOB WAKES WAITED 263 us AT p90
			// AGAINST 74 WHILE IDLE CPUs LEFT 22,661 SUCH HEADS A PASS. A LANE'S
			// HEAD ON ANOTHER L3 IS TAKEN ONLY WHEN THE CLOCK OWES IT: LONG-RUNNING
			// WORK STAYS ON AS FEW L3s AS IT CAN (AFFINITY TAILOR,
			// arXiv:2604.27915). A FAR LANE HOLDS HOGS AS WELL AS DISPLACED WORK, A
			// HOG BLOCKS TOO SELDOM FOR ITS OWN REFILL TO BE READ, AND TAKING ONE
			// THERE AT THE COST OF ANY MOVE MOVED HOGS ACROSS THE BOX (scale's
			// long-run and burst p99 1 TO 2 ms). A HEAD WITH NO HABIT YET IS
			// PRICED AS OWED, AND SO IS EVERY HEAD BEFORE 6.19, WHICH HAS NO
			// LOCKLESS PEEK: WALKED WITH THE DSQ ITERATOR INSTEAD, dispatch READ
			// 177,923 INSTRUCTIONS AGAINST 51,693 AT THE VERIFIER.
			// A FAN-OUT'S BRANCH, A WAKE NOT YET RUN, TAKES THE NEXT CORE A SLICE
			// FREES AT ITS MOVE'S REFILL, AS AN IDLE ONE TAKES IT: THE BRANCHES
			// WAIT ON GRANTS, AND WITH EVERY TIER FANNING OUT A SCHEDULER WITHOUT
			// HANDOFFS LEADS (GROUPER, arXiv:2609.14123). HELD FOR ITS HABIT,
			// contended's JOBS WAITED OVER 50 us ON THE CPU THEY WERE SEATED ON
			// 3,726 TIMES A PASS AGAINST 2,022.
			u64 hold = 0;
			if (k == MOVE_FAR && c->lanes) {
				hold = codel_target_ns;
			} else if (!c->would_idle) {
				struct task_struct *h = bpf_ksym_exists(scx_bpf_dsq_peek)
					? scx_bpf_dsq_peek(pdsq) : NULL;
				const struct task_ctx *hc = h ? lookup_task_ctx(h) : NULL;
				hold = hc && hc->avg_run_ns ? hc->avg_run_ns : codel_target_ns;
				if (hold > codel_target_ns)
					hold = codel_target_ns;
				if (hc && hc->fanout_wake)
					hold = 0;
			}
			u64 bound = refill + hold + split;
			if (peer_wait >= bound && !hand_back) {
				// THE MOVE IS TAKEN IN THE WALK, SO A RACE LOST TO ANOTHER
				// THIEF OR TO THE PEER'S OWN STEP 0 WALKS ON TO THE NEXT
				// QUALIFYING PEER INSTEAD OF ENDING THE SCAN.
				if (scx_bpf_dsq_move_to_local(pdsq, 0)) {
					c->best_peer = (s32)peer;
					c->rescue = c->lanes && peer_wait > codel_target_ns;
					return 1;
				}
				// A RACE LOST, COUNTED HERE AND NOT CARRIED IN THE WALK'S
				// STATE. CARRIED THERE IT WAS A COUNT THE CODE AFTER THE WALK
				// BRANCHED ON, SO THE VERIFIER HELD EACH VALUE AS A STATE OF
				// ITS OWN, AND WITH A SEAT'S FAR HEAD PRICED AS OWED dispatch
				// RAN PAST THE MILLION-INSTRUCTION LIMIT. COUNTED HERE IT
				// READS 51,675.
				struct panda_stats *ls = get_stats();
				if (ls)
					ls->nr_steal_lost += 1;
			} else {
				// A HEAD FOUND WAITING AND LEFT, COUNTED BY THE BOUND THAT
				// LEFT IT: THE PRICES' REFUSAL COUNTERS. WRITTEN HERE AND NOT
				// CARRIED IN THE WALK'S STATE: THREE COUNTS THERE TOOK THE
				// VERIFIER FROM 43,000 INSTRUCTIONS OF dispatch TO 123,000.
				struct panda_stats *rs = get_stats();
				if (rs) {
					u32 idx = ((c->lanes ? 2 : 0) + (c->would_idle ? 0 : 1)) *
						  STEAL_REF_ROW +
						  (peer_wait < refill ? STEAL_REF_YOUNG
						   : peer_wait < bound - split ? STEAL_REF_PRICE
						   : STEAL_REF_PAIR);
					rs->nr_steal_refused[idx & (STEAL_REF_SLOTS - 1)] += 1;
				}
				// THE SECOND LOOK'S MARK: A SEAT'S HEAD A CPU ABOUT TO IDLE
				// LEAVES THAT COMES OF AGE SOONER THAN WAKING THIS CPU AGAIN
				// WOULD TAKE. THE FREEING LOOK SETS THE WINDOW'S END, THE
				// LATEST OF THE HEADS IT LEAVES TO REACH IT. A HEAD FARTHER
				// FROM ITS AGE IS LEFT AS IT WAS, AND SO IS ONE ITS RESIDENT
				// HANDS BACK.
				if (c->would_idle && !c->lanes && !hand_back) {
					u64 to_age = bound - peer_wait;
					if (to_age <= wake_price((s32)c->my_cpu)) {
						struct steal_look *lk =
							&steal_look[cpu_slot(c->my_cpu)];
						if (lk->first) {
							u64 due = c->now + to_age;
							if (lk->left_at != c->now || due > lk->until)
								lk->until = due;
						}
						lk->left_at = c->now;
					}
				}
			}
		}
	return 0;
}

// A LANE THAT WAITED PAST THE LIVE TARGET WAS SERVED: THE OSCILLATOR'S FORCING
// TERM, THE EVENT THE DOMAIN QUEUE'S AGED SERVE COUNTED. EVERY DISPATCH THAT
// SERVES ONE, ITS OWN OR A PEER'S, IS A RESCUE, AND THE RESCUE RATE IS WHAT
// PULLS THE TARGET DOWN UNDER LOAD. A SEAT SERVED LATE IS NOT ONE: THE RESCUE
// MEASURES THE REQUEUE CLASS'S BACKLOG. FIXING THE TARGET AT ITS EQUILIBRIUM
// INSTEAD BROKE THE 8C LATENCY PROBE.
static __always_inline void rescue_served(struct panda_stats *s)
{
	if (s)
		s->nr_rescue += 1;
	__sync_fetch_and_add(&global_rescue_count, 1);
}

// ONE STEAL WALK OVER THE PEERS' SEATS, OR THEIR LANES. TRUE IF A TASK MOVED.
// SINGLE LOOP OVER affinity_rank: SLOT 0 IS THE SMT SIBLING, THEN THE REST OF
// THE L3, THEN THE OTHER L3s, SO THE FIRST QUALIFYING PEER IS THE CLOSEST. A
// BUSY CPU WALKS ITS OWN L3. A CPU ABOUT TO IDLE WALKS THE WHOLE RANK: IT IS ON NO WAKE PATH AND AN EMPTY PEER COSTS ONE
// queue_wait READ. ON frame heavy 34 PERCENT OF THE WAKES OVER 100 us WAITED
// WITH AN IDLE CPU FREE, AGAINST 27 UNDER THE DOMAIN QUEUE, WHOSE DRAIN REACHED
// THE OTHER L3 WHOLE.
static __always_inline bool steal_from(s32 cpu, u64 now, bool would_idle,
					   bool lanes)
{
	u32 my_cpu = (u32)cpu;
	struct steal_scan_ctx sctx = {
		.now = now, .base = my_cpu * MAX_AFFINITY_CANDIDATES,
		.my_cpu = my_cpu, .dom = cpu_domain_of(cpu),
		.best_peer = -1,
		.would_idle = would_idle, .lanes = lanes, .rescue = false,
	};
	bpf_loop(MAX_AFFINITY_CANDIDATES, steal_scan_step, &sctx, 0);
	if (sctx.best_peer < 0)
		return false;
	struct panda_stats *s = get_stats();
	if (s) {
		s->nr_dispatches += 1;
		s->nr_steal += 1;
		// STEAL: task's home is best_peer, now consumed by `cpu`.
		cross_domain_bump(s, XDOM_STEAL, sctx.best_peer, cpu);
	}
	if (sctx.rescue)
		rescue_served(s);
	return true;
}

// DISPATCH: CPU IS IDLE AND NEEDS WORK. EVERY RUNNABLE TASK WAITS ON ONE CPU'S
// SEAT OR LANE, SO THE STEAL IS THE ONE CROSS-CPU PATH:
//   UNIFIED BOUND, FIRST (sweep_bound_preempt -- off-tick, NO_HZ_FULL-immune)
//   AGED LANE: THE OWN LANE, PAST THE TARGET AND OLDER THAN THE SEAT
//   CUT'S WAKEE: KEPT WHEN ITS OWN CUT'S KICK PREEMPTED IT
//   0. OWN SEAT (CACHE-HOT, ZERO CONTENTION)
//   1. STEAL A PEER'S SEAT
//   2. OWN LANE
//   3. STEAL A PEER'S LANE
//   KEEP_RUNNING IF PREV STILL WANTS CPU AND NOTHING QUEUED
// ONE TASK INTO THE LOCAL DSQ PER DISPATCH. THE KERNEL RUNS A LOCAL TASK
// WITHOUT CALLING dispatch(), SO A SECOND TASK MOVED HERE WOULD WAIT OUT THE
// FIRST'S WHOLE SLICE ON A QUEUE THAT HAS NO CLOCK, AHEAD OF EVERYTHING SEATED
// ON THIS CPU AFTER IT, WHERE NO DECISION CAN READ THAT WAIT.
void BPF_STRUCT_OPS(panda_dispatch, s32 cpu, struct task_struct *prev)
{
	struct panda_stats *s;
	u64 now = bpf_ktime_get_ns();

	// UNIFIED BOUND, FIRST: RESCUE ANY CPU WHOSE PER-CPU DSQ HEAD HAS WAITED
	// PAST lag_cap_ns, BEFORE THIS CPU RUNS ITS OWN PLACEMENT WATERFALL. A HARD
	// INVARIANT AHEAD OF PLACEMENT, RUN OFF ANOTHER CPU'S DISPATCH SO THE HELD
	// CPU'S OWN TICK IS NOT NEEDED. UNCONDITIONAL AND NOT TO BE REORDERED.
	if (sweep_bound_preempt(now, (u32)cpu)) {
		s = get_stats();
		if (s)
			s->nr_dispatches += 1;
		return;
	}

	if ((u64)cpu >= nr_cpu_ids)
		return;
	u32 slot = cpu_slot((u32)cpu);

	// THE AGED LANE. THE SEAT AND THE LANE ARE JUDGED ON THE ONE CLOCK: WHEN
	// THE LANE HAS WAITED PAST codel_target_ns AND LONGER THAN THE SEAT, IT
	// GIVES THIS DISPATCH ITS TASK AND THE SEAT GIVES THE NEXT, SO A CPU WITH
	// HOT WAKES STILL VISITS ITS AGED REQUEUES AND A WORKQUEUE WORKER IS NOT
	// STARVED THERE. THE SERVE IS A RESCUE.
	// A CPU CARRYING A LIVE HANDOFF PAIR -- A PARTNER SEATED ON IT WITHIN ONE
	// LIVE TARGET -- SERVES ITS SEAT FIRST, SO THE PARTNER THE TIGHT SEAT JUST
	// PUT THERE IS NOT PASSED FOR A REQUEUE: WITHOUT IT ipc's 12C PIPE p99 READ
	// 551 us AGAINST 15. PAST lag_cap_ns THE LANE IS SERVED ANYWAY, SO THE
	// STARVATION BOUND STANDS.
	u64 lane_wait = queue_wait(&lane_qclock[slot], now);
	{
		u64 rw = lane_resumed_wait(&lane_qclock[slot], now);
		if (rw > lane_wait)
			lane_wait = rw;
	}
	u64 pw = pair_warm_ns[slot];
	bool pair_live = pw && now >= pw && now - pw < codel_target_ns &&
			 lane_wait < lag_cap_ns;
	if (!pair_live && lane_wait > codel_target_ns &&
		lane_wait > queue_wait(&pcpu_qclock[slot], now) &&
		scx_bpf_dsq_move_to_local(lane_dsq((u32)cpu), 0)) {
		s = get_stats();
		if (s)
			s->nr_dispatches += 1;
		rescue_served(s);
		return;
	}

	// A CUT'S WAKEE, PREEMPTED BY ITS OWN CUT'S KICK (CUT_SELF_KICK_NS), KEEPS
	// ITS CPU HERE, WHERE THE SUCCESSOR IS CHOSEN. THE KICK ZEROED ITS SLICE,
	// AND WITH THE LOCAL DSQ EMPTY THE KERNEL ASKS THIS dispatch: A TASK MOVED
	// HERE RAN FIRST AND THE WAKEE, PUT BACK AT THE LOCAL HEAD BY enqueue, WAITED
	// OUT ITS RUN. GIVEN ITS SLICE BACK IT IS KEPT AND NO SUCCESSOR IS PICKED.
	// IT GOES BEFORE THE SEAT'S QUEUE: THE CUT PUT IT ON AN EMPTY LOCAL DSQ, SO
	// HAD THE KICK LANDED FIRST IT WOULD HAVE RUN AHEAD OF EVERY WAKE ON THAT
	// QUEUE.
	// THE SWEEP BOUND AND THE AGED LANE ABOVE STILL COME FIRST.
	if (prev && !(prev->flags & PF_EXITING) &&
	    (prev->scx.flags & SCX_TASK_QUEUED)) {
		struct task_ctx *ptc = lookup_task_ctx(prev);
		if (ptc && ptc->cut_at &&
		    pcpu_qclock[slot].cut_pid == prev->pid &&
		    now - ptc->cut_at < CUT_SELF_KICK_NS) {
			ptc->cut_at = 0;
			scx_bpf_task_set_slice(prev, task_slice(ptc, get_knobs()));
			s = get_stats();
			if (s) {
				s->nr_cut_reseat += 1;
				s->nr_keep_running += 1;
				s->nr_dispatches += 1;
			}
			return;
		}
	}

	// STEP 0: OWN SEAT -- HIGHEST PRIORITY, CACHE-HOT.
	// THE MOVE IS ASKED ONLY OF A QUEUE WHOSE CLOCK COUNTS WORK ON IT, HERE AND
	// AT THE OWN LANE BELOW. A CPU ABOUT TO IDLE WITH NOTHING QUEUED ASKED BOTH
	// EVERY TIME AND BOTH FAILED: 21,000 FAILED MOVES A SECOND ON A STEAM DECK
	// IN PLAY, HALF THE SEAT'S AND HALF THE LANE'S, ALL BUT 6 IN 3.8 MILLION ON
	// AN EMPTY QUEUE. THE CLOCK COUNTS AN ARRIVAL AFTER ITS INSERT AND THE
	// INSERTER'S KICK FOLLOWS THE COUNT, SO A TASK THAT LANDS BEHIND THIS READ
	// BRINGS THIS CPU BACK HERE.
	struct queue_clock *sq = &pcpu_qclock[slot];
	if ((sq->arrivals > sq->departures || untracked_queued) &&
	    scx_bpf_dsq_move_to_local((u64)cpu, 0)) {
		s = get_stats();
		if (s)
			s->nr_dispatches += 1;
		return;
	}

	// A CPU WITH NO prev TO KEEP -- IT BLOCKED, IS EXITING OR NEVER WAS -- AND
	// NOTHING ON ITS OWN LANE IS ABOUT TO IDLE. ONE WHOSE LANE HOLDS A REQUEUE
	// IS NOT: A PEER'S HEAD TAKEN THERE RUNS WHILE THAT REQUEUE WAITS, AS prev
	// WAITS WHEN A BUSY CPU STEALS, SO IT TAKES ONLY A HEAD THE CLOCK ALREADY
	// OWES. COUNTED AS ABOUT TO IDLE, A CPU WHOSE CUT WAKEE HAD JUST BLOCKED
	// TOOK A PEER'S WAKE ONCE IT HAD WAITED ITS REFILL, WHILE THE HOG THE CUT
	// HAD DISPLACED WAITED ON ITS LANE: helicoprion's LOADED PAIRS TURNED 250K
	// ROUND TRIPS A SECOND AGAINST 285K AND ITS HOGS DID 760K UNITS OF WORK A
	// SECOND AGAINST 830K. THE LANE'S CLOCK DECIDES, AS AT STEP 2.
	struct queue_clock *lq = &lane_qclock[slot];
	bool would_idle = !(lq->arrivals > lq->departures || lq->resumed_n) &&
			  !(prev && !(prev->flags & PF_EXITING) &&
			    (prev->scx.flags & SCX_TASK_QUEUED));
	// THE FREEING LOOK: A TASK JUST LEFT THIS CPU. THE WALK READS WHETHER IT
	// IS ONE FROM THIS CPU'S LINE, AND ONLY A CPU ABOUT TO IDLE WRITES IT.
	struct steal_look *lk = &steal_look[slot];
	if (would_idle)
		lk->first = prev != NULL;

	// SCAN RATE-LIMIT, ONE WINDOW FOR BOTH WALKS. A CPU ABOUT TO IDLE SCANS
	// EVERY TIME: IT IS ON NO WAKE PATH, AND WHAT IT LEAVES WAITS WHILE IT
	// SLEEPS. A BUSY CPU SCANS ONCE PER codel_target_ns, SINCE THE PEER WALK IS
	// THE DOMINANT PER-DISPATCH CACHE COST UNDER WAKE-HEAVY LOAD AND A PEER
	// CANNOT ACCUMULATE STEALABLE BACKLOG FASTER; BETWEEN ITS SCANS tick()'s
	// REMOTE SCAN AND THE SWEEP BOUND EVERY QUEUE.
	u32 zero = 0;
	u64 *last_scan = bpf_map_lookup_elem(&last_steal_scan, &zero);
	bool due = !last_scan || *last_scan == 0 ||
		   (now - *last_scan) >= codel_target_ns;
	if (due && last_scan)
		*last_scan = now;
	bool scan = would_idle || due;

	// STEP 1: A PEER'S SEAT. A WAKE WAITING ELSEWHERE COMES BEFORE THIS CPU'S
	// OWN REQUEUES, AS THE SEAT COMES BEFORE THE LANE.
	if (scan && steal_from(cpu, now, would_idle, false))
		return;

	// STEP 2: OWN LANE, WHATEVER ITS AGE -- THIS CPU'S OWN REQUEUES, WARM. A
	// TASK RESUMED AT ITS HEAD IS IN NONE OF THE CLOCK'S COUNTS AND IS READ
	// FROM ITS OWN.
	if ((lq->arrivals > lq->departures || lq->resumed_n || untracked_queued) &&
	    scx_bpf_dsq_move_to_local(lane_dsq((u32)cpu), 0)) {
		s = get_stats();
		if (s)
			s->nr_dispatches += 1;
		return;
	}

	// STEP 3: A PEER'S LANE, AT THE SAME PRICES.
	if (scan && steal_from(cpu, now, would_idle, true))
		return;

	// THE SECOND LOOK: THIS CPU IS ABOUT TO IDLE AND ITS WALK LEFT A SEAT'S
	// HEAD UNDER THE LOOK'S BOUND, INSIDE THE WINDOW ITS FREEING LOOK OPENED.
	// SCX_KICK_IDLE ON ITSELF: THE KERNEL FINISHES THIS CYCLE, PICKS THE IDLE
	// TASK AND RESCHEDULES IT, AND dispatch() RUNS AGAIN A MICROSECOND OR TWO
	// LATER. A CPU GIVEN WORK IN BETWEEN IS NOT IDLE AND IS NOT KICKED.
	if (would_idle && lk->left_at == now && now < lk->until) {
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		return;
	}

	// NOTHING QUEUED OR STEALABLE -- KEEP PREV RUNNING IF POSSIBLE
	if (prev && !(prev->flags & PF_EXITING) &&
		(prev->scx.flags & SCX_TASK_QUEUED)) {
		struct task_ctx *tctx = lookup_task_ctx(prev);
		struct tuning_knobs *knobs = get_knobs();
		scx_bpf_task_set_slice(prev,
			tctx ? task_slice(tctx, knobs)
				 : (knobs ? knobs->slice_ns : 1000000));
		s = get_stats();
		if (s) {
			s->nr_keep_running += 1;
			s->nr_dispatches += 1;
		}
	}
}

// RUNNABLE: TASK WAKES UP -- THE WAKE STAMP AND ran_since_wake.
// NOTHING HERE TOUCHES THE OSCILLATOR. A WAKE INTO A PARKED CONTROLLER USED TO
// UN-PARK IT FROM WHATEVER CPU THE WAKE RAN ON AND SEND CPU 0 A PREEMPT KICK.
// A PARKED TARGET SITS ON ITS EQUILIBRIUM WITH NO VELOCITY, SO UNTIL A RESCUE
// ARRIVES THE RECOMPUTE THE UN-PARK ASKED FOR MOVES NOTHING, AND THE KICK RAN
// NO RECOMPUTE: THAT IS THE TICK'S. IT PREEMPTED CPU 0'S RESIDENT OR WOKE CPU 0
// FROM IDLE. THE CPU-0 TICK'S OWN DETECTOR UN-PARKS ON THE FIRST RESCUE.
void BPF_STRUCT_OPS(panda_runnable, struct task_struct *p,
		    u64 enq_flags)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (!tctx)
		return;

	u64 now = bpf_ktime_get_ns();
	tctx->ran_since_wake = false;
	tctx->wake_svc_ns = 0;

	// last_woke_at HAS ONE JOB: WAKE LATENCY. STAMPED HERE, READ AND CLEARED IN
	// running(). NOTHING ELSE READS IT.
	tctx->last_woke_at = now;
	tctx->awake_since = now;
}

// RUNNING: TASK STARTS EXECUTING -- RECORD WAKE LATENCY, SET RAN-SINCE-WAKE
void BPF_STRUCT_OPS(panda_running, struct task_struct *p)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (!tctx) {
		struct tuning_knobs *knobs = get_knobs();
		scx_bpf_task_set_slice(p,
			knobs ? knobs->slice_ns : 1000000);
		return;
	}

	u64 now = bpf_ktime_get_ns();

	// THE WAKES THE LAST RUN ISSUED: A RUN THAT WOKE ANY TASK IS FOLDED INTO THE
	// AVERAGE A BURST'S PLAN READS (burst_take), AND THE COUNT STARTS OVER.
	if (tctx->run_wakes) {
		u32 n = tctx->run_wakes << RUN_WAKES_FRAC;
		u32 avg = tctx->avg_run_wakes;
		tctx->avg_run_wakes = avg ? (u32)((s64)avg +
				(((s64)n - (s64)avg) >> EWMA_SHIFT)) : n;
		tctx->run_wakes = 0;
	}

	// THE SEAT'S TWO STAMPS, READ REMOTELY BY seat_wait(): WHEN THIS RUN BEGAN
	// AND WHAT THIS TASK'S HABIT SAYS IT WILL TAKE.
	{
		u32 slot = cpu_slot(bpf_get_smp_processor_id());
		run_start_ns[slot] = now;
		run_expect_ns[slot] = tctx->avg_run_ns;
		run_awake_ns[slot] = tctx->awake_since;
		if (tctx->awake_since && now > tctx->awake_since &&
		    now - tctx->awake_since >= lag_cap_ns)
			unslept_ran_ns[slot] = now;
	}
	tctx->run_exec_at = p->se.sum_exec_runtime;   // service base, see stopping()
	tctx->ran_since_wake = true;   // is_wakeup = !ran_since_wake
	tctx->sync_wake = 0;
	tctx->fanout_wake = 0;
	tctx->burst_answer = 0;
	tctx->waker_stays = 0;
	tctx->wake_waker = 0;
	if (tctx->handoff_seat) {
		// A DIRECT HAND-OFF'S SOJOURN, WRITTEN BY THE SEAT (seat_handoff_fast).
		struct queue_clock *hq = qclock_of((u64)(tctx->handoff_seat - 1));
		tctx->handoff_seat = 0;
		if (hq) {
			hq->progress_ns = now;
			if (tctx->wait_since && now > tctx->wait_since)
				hq->last_sojourn_ns = now - tctx->wait_since;
		}
	}
	// THE WAKE'S PRICE: A TASK HANDED TO THIS CPU WHILE IT IDLED WITH AN EMPTY
	// QUEUE WAITED ONLY FOR THE CPU TO COME OUT OF IDLE AND SWITCH IT IN.
	if (tctx->woke_idle) {
		tctx->woke_idle = 0;
		if (tctx->wait_since && now > tctx->wait_since)
			wake_cost_sample(bpf_get_smp_processor_id(),
					 now - tctx->wait_since, sweep_band_ns());
	}
	qclock_depart(tctx, now, true);   // LEFT ITS QUEUE TO RUN -- A SOJOURN
	tctx->wait_since = 0;          // WAIT ENDED -- RELEASE THE SOJOURN CLAIM

	// WAKEUP-TO-RUN LATENCY, RECORDED ONCE PER WAKEUP: last_woke_at IS CLEARED
	// AFTER THE READ.
	if (tctx->last_woke_at && now > tctx->last_woke_at) {
		u64 wake_lat = now - tctx->last_woke_at;

		tctx->last_woke_at = 0;

		struct panda_stats *s = get_stats();
		if (s) {
			s->wake_lat_samples += 1;
			s->wake_lat_sum += wake_lat;
		}
	}

	struct tuning_knobs *knobs = get_knobs();
	scx_bpf_task_set_slice(p, task_slice(tctx, knobs));
}

// STOPPING: TASK YIELDS CPU -- CACHE THE WEIGHT, PIN THE HOME, FEED THE
// DEMAND WINDOW WITH THE SERVICE JUST RENDERED
void BPF_STRUCT_OPS(panda_stopping, struct task_struct *p,
		    bool runnable)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (!tctx)
		return;

	tctx->cached_weight = effective_weight(p);
	s32 from = tctx->last_cpu;
	u32 here = bpf_get_smp_processor_id();
	tctx->last_cpu = (s32)here;
	// STABLE HOME: PIN ONCE TO THE FIRST CPU WE RUN ON; NEVER CHASE last_cpu
	// (REWRITTEN EVERY STOP -> THE MIGRATION-STORM ROOT). RE-HOME ONLY IF THE OLD
	// HOME WENT INVALID (IT WENT OFFLINE, OR THE TASK'S MASK DROPPED IT) SO WE
	// NEVER STRAND THE TASK. THE MASK ALONE DOES NOT SAY: A DEFAULT MASK KEEPS
	// AN OFFLINE CPU.
	if (!seat_ok(tctx->home_cpu) ||
	    !bpf_cpumask_test_cpu(tctx->home_cpu, p->cpus_ptr))
		tctx->home_cpu = tctx->last_cpu;

	// SERVICE, NOT ELAPSED. IRQ AND SOFTIRQ TIME LANDS INSIDE THE
	// running()..stopping() WINDOW, SO ELAPSED WOULD CREDIT A TASK FOR WORK IT
	// NEVER GOT TO DO -- AND THIS SCHEDULER GENERATES THAT INTERRUPT LOAD ITSELF.
	// OVER-CREDITING GRANTS STANDING, STANDING GRANTS THE LONG QUANTUM, AND THE
	// LONG QUANTUM IS WHAT A FLOORED WAKE QUEUES BEHIND. sum_exec_runtime IS THE
	// KERNEL'S OWN EXECUTION ACCOUNTING AND EXCLUDES EXACTLY THAT TIME.
	u64 svc = p->se.sum_exec_runtime > tctx->run_exec_at
		? p->se.sum_exec_runtime - tctx->run_exec_at : 0;
	bool whole = !tctx->wake_svc_ns;
	tctx->wake_svc_ns += svc;

	// SERVICE LEDGER: A RUN THAT CONSUMED A FULL TARGET ADVANCES THE COUNT, ANY
	// SHORTER RUN CLEARS IT. SATURATES SO A LONG HOG CANNOT BANK UNBOUNDED CREDIT.
	if (svc >= codel_target_ns) {
		if (tctx->standing_runs < STANDING_CAP)
			tctx->standing_runs += 1;
	} else {
		tctx->standing_runs = 0;
	}

	// THE RUN HABIT. THE SAMPLE IS THIS RUN'S SERVICE, CLAMPED TO FOUR LIVE
	// TARGETS SO ONE LATE PREEMPT CANNOT PULL THE AVERAGE OUTSIDE THE RANGE
	// ANY READER USES; A HOG IS A HOG AT ONE TARGET. SEEDED ON THE FIRST
	// SAMPLE, THEN avg += (sample - avg) / 8 WITH A SIGNED SHIFT, NO DIVIDE.
	// THE BUCKET COUNT IS THE DISTRIBUTION THE PRICE IS READ AGAINST.
	{
		u64 cap = codel_target_ns * EWMA_SAMPLE_CAP_TARGETS;
		u64 sample = svc > cap ? cap : svc;
		u64 avg = tctx->avg_run_ns;
		// THE REFILL'S SAMPLE, READ AGAINST THE HABIT BEFORE THIS RUN MOVES IT:
		// A RUN THAT WAS ITS WAKE'S WHOLE SERVICE AND ENDED IN A BLOCK, FILED BY
		// THE MOVE FROM WHERE THE TASK'S LAST RUN ENDED.
		if (!runnable && whole && avg && from >= 0)
			move_sample(from, here, sample, avg, sweep_band_ns());
		if (!avg) {
			avg = sample;
		} else {
			s64 d = (s64)sample - (s64)avg;
			avg = (u64)((s64)avg + (d >> EWMA_SHIFT));
		}
		tctx->avg_run_ns = avg;
		struct panda_stats *s = get_stats();
		if (s)
			s->ewma_hist[ewma_bucket(avg) & (EWMA_HIST_BUCKETS - 1)] += 1;
	}
}

// THE OSCILLATOR, STEPPED BY CPU 0's TICK ALONE, ITS ONE WRITER. A SUBPROGRAM
// OF ITS OWN AND NOT INLINED: EVERY OTHER CPU's TICK CARRIES NONE OF ITS BODY.
static __noinline void osc_step(void)
{
	// DAMPED HARMONIC OSCILLATOR (FULL FORM):
	//     ẍ + 2γẋ + ω₀²(x - c_eq) = F(t)
	// F(t): RESCUE-DRIVEN IMPULSE (NEGATIVE: TIGHTEN DETECTOR)
	// 2γẋ: DAMPING (v >> damping_shift)
	// ω₀²(x - c_eq): SPRING (RESTORING TOWARD R_eff EQUILIBRIUM)
	// BUTTERWORTH-OPTIMAL DAMPING (ζ ≈ 0.707) VIA
	// spring_shift = 2*damping_shift + 1. ~4.3% STEP-RESPONSE
	// OVERSHOOT PER IMPULSE KEEPS THE CONTROLLER PROBING THE
	// CONVEX-RESPONSE BOUNDARY INSTEAD OF PARKING INSIDE IT
	// (SONTAG'S LOGARITHMIC-RATE CONVEXITY).
	// 12C (DENSE): SPRING SHIFT 3, FAST RESTORE.
	// 2C (THIN): SPRING SHIFT 11, GENTLE RESTORE.
	// A PLAIN LOAD: ONLY THIS TICK READS THE COUNT, AND A RESCUE ADDED AFTER
	// IT IS THE NEXT TICK'S FORCING, SO THE LOCKED ADD OF ZERO THAT READ IT
	// BOUGHT NOTHING.
	u64 cur = READ_ONCE(global_rescue_count);
	// A CPU WENT OFFLINE (SUSPEND TAKES THEM ONE BY ONE): THE
	// RESCUES COUNTED ACROSS IT ARE NOT THIS TICK'S FORCING, AND
	// THE VELOCITY THEY BUILT IS DROPPED WITH THEM. THE COUNT ITSELF
	// IS LEFT ALONE; ONLY THIS TICK'S VIEW OF IT MOVES.
	if (osc_reset_req) {
		osc_reset_req = false;
		prev_rescue_snapshot = cur;
		oscillator_velocity_ns = 0;
	}
	u64 delta = cur - prev_rescue_snapshot;
	prev_rescue_snapshot = cur;

	// ENVELOPE THRESHOLDS: DERIVED FROM THE SPRING/DAMP
	// DEAD-BAND QUANTA (THE ENERGY OF ONE NO-OP-RESOLUTION
	// STEP ON EACH AXIS), PRE-SCALED BY THE RESERVOIR GAIN
	// (<< DECAY_SHIFT: A STEADY INSTANTANEOUS ENERGY E
	// CONVERGES THE RESERVOIR TO E << DECAY_SHIFT). RELEASE
	// SITS 2x ABOVE PARK -- MULTIPLICATIVE HYSTERESIS, A
	// SCHMITT TRIGGER ON ENERGY, NOT A CHANGE-POINT
	// ACCUMULATOR. TWO SHIFTS AND AN ADD PER PASS: FREE.
	u64 env_floor =
		(1ULL << (2 * oscillator_damping_shift)) +
		(1ULL << (2 * oscillator_spring_shift));
	u64 env_park = env_floor << (OSC_ENV_DECAY_SHIFT + 1);
	u64 env_release = env_floor << (OSC_ENV_DECAY_SHIFT + 2);

	if (osc_env_parked) {
		// ARMED DETECTOR, EVERY TICK, THREE COMPARES: A
		// RESCUE EVENT (DISCRETE COUNT -- ONE RESCUE IS A
		// REAL EVENT, NOT ANALOG NOISE, SO NO EPSILON),
		// THE EQUILIBRIUM MOVED UNDER THE PARKED VALUE
		// (A tau RETUNE), OR THE MAX-PARK HEARTBEAT.
		if (delta == 0 &&
		    codel_target_ns == codel_seed_ns &&
		    ++osc_env_park_ticks < OSC_ENV_HEARTBEAT_TICKS)
			return;
		// THE DETECTOR FIRED: FULL RECOMPUTE THIS SAME TICK,
		// BEFORE ANY DISPATCH PRICES AGAINST THE TARGET AGAIN --
		// NEVER "RESUME CADENCE AND WAIT ONE PERIOD".
		// REFRACTORY DWELL: RE-PRIME THE RESERVOIR ABOVE
		// RELEASE SO CONTRACTION RESTARTS FROM SCRATCH AND
		// A BURST CANNOT IMMEDIATELY RE-PARK.
		osc_env_unpark();   // the one un-park site
	} else if (delta == 0 && osc_env_energy < env_release) {
		// GRADED BAND: CONTRACTION IS GRADUAL (DIVIDED
		// CADENCE), EXPANSION IS INSTANT (ANY RESCUE
		// FALLS THROUGH TO THE FULL RECOMPUTE ABOVE).
		// THE BAND IS DELIBERATELY SHORT -- RACE INTO
		// PARK; THE COST CURVE IS FLAT FOR THE FIRST
		// FEW CADENCE CUTS AND ALL THE RISK IS DEEPER.
		if (++osc_env_skip < OSC_ENV_GRADED_DIV)
			return;
		osc_env_skip = 0;
		if (osc_env_energy < env_park) {
			// PARK: PIN THE TARGET AT THE FIXED POINT
			// THE DYNAMICS CONVERGE TO (ASYMPTOTICALLY
			// EXACT, ONE STORE), FREEZE THE VELOCITY
			// INTEGRATOR (ANTI-WINDUP: IT MUST NOT
			// ACCUMULATE ACROSS THE BAND AND SLINGSHOT
			// AT WAKE), STOP THE ARITHMETIC.
			codel_target_ns = codel_seed_ns;
			oscillator_velocity_ns = 0;
			osc_env_parked = true;
			osc_env_park_ticks = 0;
			return;
		}
	} else {
		osc_env_skip = 0;
	}

	// FORCING TERM: ONLY RESCUE EVENTS. THE FORMER QUIET-TICK
	// "RELAX" DRIFT WAS A PRIMITIVE PROXY FOR THE SPRING; WITH
	// AN ACTUAL RESTORING TERM IT IS REDUNDANT (AND, WORSE,
	// PUSHED x AWAY FROM c_eq EVERY QUIET TICK).
	s64 impulse = 0;
	if (delta > 0) {
		u64 capped = delta > 8 ? 8 : delta;
		impulse = -((s64)(capped * OSCILLATOR_PULL_NS *
			oscillator_pull_scale));
	}

	oscillator_velocity_ns += impulse;

	// SPRING (-ω₀²(x - c_eq)): PULL VELOCITY TOWARD RESTORING x
	// BACK TO c_eq. IF x > c_eq -> NEGATIVE v IMPULSE (PULL DOWN);
	// IF x < c_eq -> POSITIVE v IMPULSE (PULL UP). ARITHMETIC
	// RIGHT-SHIFT ON SIGNED s64 PRESERVES THE SIGN.
	s64 disp = (s64)codel_target_ns -
		   (s64)codel_seed_ns;
	oscillator_velocity_ns -= disp >> oscillator_spring_shift;

	// DAMPING (-2γẋ): VELOCITY DECAY VIA bit-SHIFT.
	oscillator_velocity_ns -= oscillator_velocity_ns >>
		oscillator_damping_shift;

	if (oscillator_velocity_ns > oscillator_velocity_cap)
		oscillator_velocity_ns = oscillator_velocity_cap;
	if (oscillator_velocity_ns < -oscillator_velocity_cap)
		oscillator_velocity_ns = -oscillator_velocity_cap;

	// INTEGRATE: x_{n+1} = x_n + v_{n+1}. CLAMP TO THE WORKING
	// WINDOW [floor, max] AS A FINAL SAFETY RAIL; THE SPRING
	// EQUILIBRIUM ITSELF IS PRE-CLAMPED INTO THIS RANGE IN
	// apply_tau_scaling() SO THE SPRING NEVER PULLS OUT OF BOUNDS.
	s64 nc = (s64)codel_target_ns + oscillator_velocity_ns;
	if (nc < (s64)codel_target_floor_ns)
		nc = (s64)codel_target_floor_ns;
	if (nc > (s64)codel_target_max_ns)
		nc = (s64)codel_target_max_ns;
	codel_target_ns = (u64)nc;

	// THE LOOP IS CLOSED BY CONSTRUCTION: THE AGED-LANE SERVE AND THE
	// LANE STEAL TEST A LANE'S WAIT AGAINST codel_target_ns ITSELF, SO
	// global_rescue_count -> codel_target_ns -> rescue rate ->
	// global_rescue_count closes with no shadow copy to track.

	// RESERVOIR UPDATE: POST-INTEGRATE STATE, VALUES ALREADY
	// IN HAND -- THE ENVELOPE READS WHAT THE RECOMPUTE JUST
	// MAINTAINED, IT NEVER DERIVES ANYTHING OF ITS OWN
	// (FREE-COMPUTE). DECAYED ACCUMULATION RATHER THAN
	// INSTANTANEOUS ENERGY: INSTANTANEOUS RIPPLES AT 2w AND
	// A CADENCE KEYED TO IT WOULD PUMP THE TRANSIENT IT IS
	// DAMPING (PARAMETRIC RESONANCE).
	{
		s64 ed = (s64)codel_target_ns -
			 (s64)codel_seed_ns;
		s64 ev = oscillator_velocity_ns;
		osc_env_energy -=
			osc_env_energy >> OSC_ENV_DECAY_SHIFT;
		osc_env_energy +=
			(u64)(ed * ed) + (u64)(ev * ev);
	}
}

// TICK: SOJOURN ENFORCEMENT AND THE PER-CPU BAND
// FIRES ON EVERY KERNEL SCHEDULER TICK (HZ-DEPENDENT, 1-4MS) REGARDLESS
// OF SLICE LENGTH. THREE RESPONSIBILITIES:
// 1. THE LANE: THIS CPU'S REQUEUES WAITING PAST THE TARGET SELF-PREEMPT IT.
// 2. SOJOURN: A PER-CPU QUEUE, THIS CPU'S OR ONE OF A ROTATING FOUR, WHOSE
//    WAIT PASSED codel_thresh_ns GETS ITS RESIDENT PREEMPTED.
// 3. THE BAND: WHEN THIS CPU'S OWN QUEUE HAS WAITED A BAND, ITS RESIDENT IS
//    PREEMPTED, PACED BY THE SEAT'S JUDGE.
void BPF_STRUCT_OPS(panda_tick, struct task_struct *p)
{
	struct panda_stats *s = get_stats();
	struct tuning_knobs *knobs = get_knobs();
	// THE TICK READS ITS CPU AND THE CLOCK ONCE, AND EVERY BLOCK BELOW JUDGES
	// ON THEM. EACH BLOCK READ ITS OWN: FIVE READS OF THE CPU AND THREE OF THE
	// CLOCK A TICK.
	u32 cpu = bpf_get_smp_processor_id();
	u64 now = bpf_ktime_get_ns();

	// WHICH FIELD OF THE PREEMPT COUNT A HARD INTERRUPT SETS, READ FROM INSIDE
	// ONE. wake_by_task READS THAT FIELD.
	irq_ctx_learn();

	// TAU-SCALING: RE-DERIVE THE TIMING STATICS IF THE LOADER WROTE A NEW
	// TOPOLOGY, AT INITIAL DETECT OR ON HOTPLUG. NOT GATED TO CPU 0 --
	// A CPU-0 GATE LEAVES EVERY tau-DERIVED STATIC AT ITS 12C FALLBACK UNTIL THE
	// FIRST CPU-0 TICK. IDEMPOTENT UNDER NO CHANGE, AND THE CAS ON THE APPLIED
	// GENERATION MAKES CONCURRENT CALLS SAFE: THE FIRST CALL WINS, THE REST
	// SHORT-CIRCUIT ON A SINGLE COMPARE.
	apply_tau_scaling();

	// THE MOVE'S PRICE: THIS CPU QUOTES WHAT ITS SAMPLES MEASURED.
	move_quote_publish(cpu);

	// STALL DECISION AND HARD STARVATION RESCUE. NO BURST DETECTOR. NO FLAGS.
	// OSCILLATOR UPDATE STAYS GATED TO CPU 0 -- SINGLE-WRITER TO VELOCITY
	// AND POSITION FIELDS, NO NEED FOR CAS IN THE INTEGRATION LOOP.
	// ITS ONE WRITER COPIES THE TARGET INTO THE STATISTICS. A COPY ON EVERY
	// CPU's TICK LEFT AN IDLE CPU's STALE ONE IN PLACE, AND THE EXIT SUMMARY,
	// WHICH PRINTS THE HIGHEST COPY, PRINTED A STALE ONE.
	if (cpu == 0) {
		osc_step();
		if (s)
			s->codel_target_live = codel_target_ns;
	}

	// THIS CPU'S LANE. A REQUEUE STARVED PAST ITS BOUND BEHIND A RESIDENT
	// SELF-PREEMPTS THIS CPU, SO dispatch()'s AGED-LANE SERVE TAKES IT. IT
	// PREEMPTS INTERACTIVE RUNNERS TOO: UNDER A FORK STORM THE CORES RUN A
	// CONVEYOR BELT OF SHORT WORKERS, EACH YIELDING FAST ONLY FOR THE NEXT ONE,
	// SO THE BURIED TASK NEVER GETS IN. A CPU CARRYING A LIVE HANDOFF PAIR
	// ANSWERS TO lag_cap_ns INSTEAD, THE TEST dispatch()'s AGED-LANE SERVE
	// HOLDS: KICKED AT THE TARGET, THE CPU'S DISPATCH SERVES ITS LANE AND THE
	// PAIR WAITS A TICK FOR SOME CPU TO STEAL IT (ipc's PIPE PAIR LOST ITS CPU
	// ABOUT EVERY 2.7 ms). THE LANE'S JUDGE
	// PACES THIS TO ONE PREEMPT PER BOUND, AND IS SHOWN THE LANE'S WAIT EVERY
	// TICK, AN EMPTY LANE'S ZERO INCLUDED: THAT IS WHAT CLEARS ITS ACT COUNT
	// ONCE THE LANE HAS DRAINED.
	{
		u32 lslot = cpu_slot(cpu);
		struct queue_clock *lq = &lane_qclock[lslot];
		u64 lw = queue_wait(lq, now);
		u64 lrw = lane_resumed_wait(lq, now);
		if (lrw > lw)
			lw = lrw;
		u64 lpw = pair_warm_ns[lslot];
		bool lpair = lpw && now >= lpw && now - lpw < codel_target_ns;
		u64 net_bound = lpair ? lag_cap_ns : codel_target_ns;
		if (queue_act(lq, lw, net_bound, net_bound, now)) {
			scx_bpf_kick_cpu((s32)cpu, SCX_KICK_PREEMPT);
			if (s)
				s->nr_preempt += 1;
			return;
		}
	}

	// PER-CPU DSQ SOJOURN: CHECK OWN DSQ + ROTATING GLOBAL SCAN.
	// LOCAL CHECK: CATCHES STALE TASKS ON THIS CPU.
	// GLOBAL SCAN: CATCHES STALE TASKS ON IDLE CPUS WHERE tick() NEVER
	// FIRES. ROTATES 4 CPUS PER TICK SO ALL CPUS GET COVERED OVER TIME.
	{
		u64 codel_thresh_ns = knobs
			? knobs->codel_thresh_ns : 2000000;

		// LOCAL: OWN PER-CPU DSQ
		if (cpu < MAX_CPUS) {
			u64 own_wait = queue_wait(&pcpu_qclock[cpu_slot(cpu)], now);
			if (own_wait > codel_thresh_ns &&
			    pcpu_kick_owed(cpu, own_wait, codel_thresh_ns, now))
				return;
		}

		// REMOTE PER-CPU DSQ SCAN.
		// A COVERAGE BUDGET OVER THE ACTIVE CPU RANGE, NOT A TIMING
		// DECISION: nr_cpu_ids IS THE NATURAL UNIT.
		// AT nr_cpu_ids <= 4 THE BUDGET OF 4 ALREADY FITS THE WHOLE
		// TOPOLOGY, SO COVER EVERY ACTIVE CPU EACH TICK; UNCONDITIONAL
		// ROTATION OVER MAX_CPUS, 1024, WOULD SPEND NEARLY EVERY SCAN
		// SLOT ON A NONEXISTENT CPU.
		// AT nr_cpu_ids > 4, ROTATE 4 CPUs PER TICK; WRAP WITHIN THE
		// ACTIVE RANGE VIA MODULO SO THE BUDGET IS SPENT ON REAL CPUs.
		// THE WINDOW STARTS AT THE CLOCK'S NUMBER PLUS THIS CPU'S WINDOW'S
		// OFFSET, AS THE SWEEP'S DOES: scan_win_count WINDOWS ROUND THE
		// MACHINE, ONE WHERE THE CLOCK'S ROTATION KEEPS A SEAT OUT NO
		// LONGER THAN lag_cap_ns.
		if (nr_cpu_ids > 0) {
			u32 nr = nr_cpu_ids;
			if (nr <= TICK_SCAN_BUDGET) {
				for (u32 i = 0; i < TICK_SCAN_BUDGET; i++) {
					if (i >= nr)
						break;
					// SAME VERIFIER-PORTABLE MASK AS THE nr > 4 BRANCH (Issue #8).
					u32 scan_cpu = i & (MAX_CPUS - 1);
					if (scan_cpu == cpu)
						continue;
					u64 rw = queue_wait(&pcpu_qclock[cpu_slot(scan_cpu)], now);
					if (rw > codel_thresh_ns)
						pcpu_kick_owed(scan_cpu, rw, codel_thresh_ns, now);
				}
			} else {
				u32 scan_base = (u32)(now >> 20) +
					(cpu % scan_win_count) * scan_win_stride;
				for (int i = 0; i < TICK_SCAN_BUDGET; i++) {
					// MASK THE INDEX, DO NOT COMPARISON-SKIP IT. OLDER
					// VERIFIERS CANNOT PROVE (scan_base + i) % nr IS
					// BOUNDED AND REJECT THE INDEXED LOAD WITH "MATH
					// BETWEEN MAP_VALUE POINTER AND REGISTER WITH
					// UNBOUNDED MIN VALUE". & (MAX_CPUS-1) IS THE
					// PORTABLE BOUND; DO NOT REPLACE IT WITH A SKIP.
					u32 scan_cpu =
						((scan_base + (u32)i) % nr) & (MAX_CPUS - 1);
					if (scan_cpu == cpu)
						continue;
					u64 rw = queue_wait(&pcpu_qclock[cpu_slot(scan_cpu)], now);
					if (rw > codel_thresh_ns)
						pcpu_kick_owed(scan_cpu, rw, codel_thresh_ns, now);
				}
			}
		}
	}

	// PER-CPU PREEMPT: THE SIGNAL IS THIS CPU'S OWN QUEUE WAIT, SO EACH CPU
	// DECIDES FROM ITS OWN STATE WITH NO GLOBAL TOKEN.
	// THE COARSE codel_thresh NET ABOVE HANDLES THE LONG WAIT; THIS IS THE TIGHT
	// BAND, AND NOTHING IS EXEMPT FROM IT.
	// THE BAND IS sweep_band_ns, BPF-DERIVED AND ALWAYS LIVE.
	if (cpu >= MAX_CPUS)
		return;
	u64 wait_age = queue_wait(&pcpu_qclock[cpu_slot(cpu)], now);
	if (wait_age == 0)
		return;

	// THE BAND IS THE OSCILLATOR'S FLOOR, 233US AT 12C, FOR EVERY RESIDENT. NO
	// POLICY ANSWERS TO ANOTHER: sched_ext SITS BELOW RT AND DEADLINE IN THE
	// CLASS HIERARCHY AND IS HANDED ONLY SCHED_NORMAL, SCHED_BATCH, SCHED_IDLE
	// AND SCHED_EXT, SO A REAL-TIME TASK NEVER REACHES THESE OPS.
	u64 band = sweep_band_ns();
	if (wait_age >= band) {
		if (pcpu_kick_owed(cpu, wait_age, band, now)) {
			if (s)
				s->nr_preempt += 1;
		}
	}
}

// ENABLE: NEW TASK ENTERS SCHED_EXT. NO VTIME -- THE SOJOURN KEY IS COMPUTED
// PER-INSERT IN task_deadline(); enable() ONLY INITIALIZES CONTEXT. A NEW TASK
// ENTERS AT "now" LIKE ANY ARRIVAL, NO PENALTY.
void BPF_STRUCT_OPS(panda_enable, struct task_struct *p)
{
	struct task_ctx *tctx = ensure_task_ctx(p);
	if (tctx) {
		tctx->ran_since_wake = false;
		tctx->run_exec_at = 0;
		tctx->last_woke_at = bpf_ktime_get_ns();
		tctx->cached_weight = WEIGHT_INTERACTIVE;
		tctx->last_waker_pid = -1;  // NO PARTNER SEEN YET
		tctx->same_waker_runs = 0;
		tctx->last_wakee_pid = -1;
		tctx->same_wakee_runs = 0;
		tctx->standing_runs = 0;   // NO SERVICE RENDERED YET
		tctx->dispatch_path = 0;
		// -1 = NEVER RAN. select_cpu's WARM PATH ANCHORS A last_cpu < 0 TASK
		// ON prev_cpu, THE PARENT'S CPU AT FORK, SO IT WARM-ROUTES INSTEAD OF
		// ALIASING CPU 0 OR SCATTERING VIA THE NODE-WIDE dfl PICK.
		tctx->last_cpu = -1;
		tctx->home_cpu = -1;   // PINNED ON FIRST RUN, IN stopping()
		tctx->queued_on = 0;   // ON NO QUEUE YET
	}
}

// INIT: DETECT TOPOLOGY, CREATE DSQs, CALIBRATE
s32 BPF_STRUCT_OPS_SLEEPABLE(panda_init)
{
	nr_nodes = __COMPAT_scx_bpf_nr_node_ids();
	if (nr_nodes < 1)
		nr_nodes = 1;
	if (nr_nodes > nr_cpu_ids)
		nr_nodes = nr_cpu_ids;

	// PER-CPU DSQs, TWO A CPU, AND EVERY RUNNABLE TASK WAITS ON ONE: THE SEAT,
	// DSQ cpu, WHERE select_cpu AND ENQUEUE TIER 0/1/2 SEAT A WAKE OR A
	// PARTNER, AND THE LANE, DSQ nr_cpu_ids + cpu, WHERE TIER 3 KEEPS A REQUEUE.
	// VISIBILITY LAYERS:
	//   1. L2 WORK STEALING IN DISPATCH -- IDLE CPUs PULL FROM SIBLINGS
	//   2. ROTATING TICK SCAN -- CATCHES STALE TASKS ON IDLE CPUs
	//   3. PER-CPU SOJOURN RESCUE -- THRESHOLD CEILING ON INVISIBILITY
	// A SEAT OR A LANE THAT CANNOT BE CREATED FAILS THE LOAD: A TASK SEATED ON
	// A QUEUE THAT DOES NOT EXIST EJECTS THE SCHEDULER LATER, WITH LESS TO SAY.
	for (u32 i = 0; i < nr_cpu_ids && i < MAX_CPUS; i++) {
		s32 err = scx_bpf_create_dsq(i, -1);
		if (!err)
			err = scx_bpf_create_dsq(lane_dsq(i), -1);
		if (err)
			return err;
	}

	// THE ONLINE SET AS THE SCHEDULER STARTS; cpu_online() AND cpu_offline()
	// KEEP IT FROM HERE. A CPU THAT MOVES BETWEEN THIS READ AND THE ATTACH
	// MOVES THE KERNEL'S HOTPLUG SEQUENCE, AND THE LOADER'S hotplug_seq HAS
	// THE ATTACH REFUSED AND RETRIED.
	const struct cpumask *online = scx_bpf_get_online_cpumask();
	int oc;
	bpf_for(oc, 0, MAX_CPUS) {
		if ((u32)oc >= nr_cpu_ids)
			break;
		cpu_up[cpu_slot((u32)oc)] = bpf_cpumask_test_cpu(oc, online);
	}
	scx_bpf_put_cpumask(online);

	// ALL TIMING-CONSTANT AND OSCILLATOR-DYNAMICS STATICS BELOW ARE DERIVED
	// FROM tau (Fiedler-based time constant) VIA apply_tau_scaling() AT THE
	// FIRST CPU-0 TICK. MIDPOINT CONSTANTS HERE PROVIDE SANE BEHAVIOR DURING
	// THE ~1MS WINDOW BETWEEN struct_ops ATTACH AND THAT FIRST TICK. THEY
	// ARE OVERWRITTEN IMMEDIATELY -- DON'T READ SIGNIFICANCE INTO THEM.
	codel_target_floor_ns      =    500000ULL;  // 500us midpoint of [200, 800]
	lag_cap_ns                 = 40000000ULL;   // 40MS, MIDPOINT OF [8, 80]
	oscillator_damping_shift   = 3;
	oscillator_spring_shift    = 7;             // = 2*3+1, BUTTERWORTH-OPTIMAL
	                                            //   (ζ ≈ 0.707, ~4.3% overshoot)
	oscillator_pull_scale      = 3;
	oscillator_velocity_cap    = (s64)((u64)OSC_VELOCITY_CAP_PER_PULL * 3);
	oscillator_velocity_ns = 0;
	prev_rescue_snapshot = 0;
	global_rescue_count = 0;

	// THE LOADER FILLS THE TABLES AND WRITES topo BEFORE IT ATTACHES, SO THE
	// TOPOLOGY IS NORMALLY ALREADY HERE AND EVERY tau-SCALED STATIC IS DERIVED
	// NOW. AN UNWRITTEN ONE LEAVES THE MIDPOINT FALLBACKS ABOVE IN PLACE UNTIL
	// THE FIRST TICK AFTER IT LANDS.
	apply_tau_scaling();

	// START PERMISSIVE. LET THE DAMPED OSCILLATION FIND THE RIGHT CENTER.
	// RESCUES PULL IT DOWN. NO STATIC FORMULA. THE WAVE FUNCTION DOES THE WORK.
	// THE CEILING IS READ ONCE THE PART HAS DERIVED IT: READ BEFORE, THE TARGET
	// STARTED AT THE STATIC 2 ms, THREE TIMES THE 12-CPU CEILING.
	codel_target_ns = codel_target_max_ns;


	return 0;
}

// EXIT: RECORD EXIT INFO FOR USERSPACE
void BPF_STRUCT_OPS(panda_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

// THE DUMP. WHEN THE KERNEL EJECTS THE SCHEDULER IT CALLS dump() ONCE,
// dump_cpu() FOR EVERY CPU AND dump_task() FOR EVERY RUNNABLE TASK, AND
// CARRIES THE TEXT IN THE EXIT INFO BESIDE ITS OWN PER-CPU AND PER-TASK
// LINES. EVERY CLOCK, EVERY SEAT STAMP AND EVERY TASK'S QUEUE IS PRINTED, SO
// A STRAND NAMES THE QUEUE IT SAT ON, THE SEAT THAT HELD IT AND THE RESCUE
// THAT DID NOT REACH IT. AGES ARE IN NS AT THE DUMP's OWN CLOCK.
void BPF_STRUCT_OPS(panda_dump, struct scx_dump_ctx *dctx)
{
	scx_bpf_dump("panda: target=%llu seed=%llu floor=%llu max=%llu lag_cap=%llu tau=%llu eq=%llu\n",
			 codel_target_ns, codel_seed_ns, codel_target_floor_ns,
			 codel_target_max_ns, lag_cap_ns, topo.tau_ns, topo.codel_eq_ns);
	scx_bpf_dump("panda: rescues=%llu slice=%llu batch=%llu thresh=%llu\n",
			 global_rescue_count, knobs_g.slice_ns,
			 knobs_g.batch_slice_ns, knobs_g.codel_thresh_ns);
	scx_bpf_dump("panda: topology generation=%llu applied=%llu\n",
			 topo.generation, last_topo_generation);
}

void BPF_STRUCT_OPS(panda_dump_cpu, struct scx_dump_ctx *dctx, s32 cpu,
		    bool idle)
{
	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return;
	u64 now = bpf_ktime_get_ns();
	u32 slot = cpu_slot((u32)cpu);
	struct queue_clock *q = &pcpu_qclock[slot];
	u64 start = run_start_ns[slot];
	u64 pw = pair_warm_ns[slot];
	scx_bpf_dump("panda: cpu %d idle=%d up=%d dom=%u queued=%d arrivals=%llu departures=%llu wait=%llu sojourn=%llu acts=%llu\n",
		     cpu, idle, cpu_up[slot], cpu_domain_of(cpu),
		     scx_bpf_dsq_nr_queued((u64)cpu), q->arrivals, q->departures,
		     queue_wait(q, now), q->last_sojourn_ns, q->acts);
	struct queue_clock *lq = &lane_qclock[slot];
	scx_bpf_dump("panda: cpu %d lane queued=%d arrivals=%llu departures=%llu wait=%llu sojourn=%llu acts=%llu\n",
			 cpu, scx_bpf_dsq_nr_queued(lane_dsq((u32)cpu)), lq->arrivals,
			 lq->departures, queue_wait(lq, now), lq->last_sojourn_ns, lq->acts);
	scx_bpf_dump("panda: cpu %d ran=%llu expect=%llu pair_warm_age=%llu next_act_in=%lld\n",
		     cpu, now > start ? now - start : 0, run_expect_ns[slot],
		     (pw && now > pw) ? now - pw : 0,
		     (s64)q->next_act - (s64)now);
}

void BPF_STRUCT_OPS(panda_dump_task, struct scx_dump_ctx *dctx,
		    struct task_struct *p)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (!tctx) {
		scx_bpf_dump("panda: no task_ctx\n");
		return;
	}
	u64 now = bpf_ktime_get_ns();
	scx_bpf_dump("panda: queued_on=%lld wait=%llu last=%d home=%d habit=%llu standing=%u wake=%d sync=%d fanout=%d path=%u allowed=%d\n",
		     (s64)tctx->queued_on - 1,
		     (tctx->wait_since && now > tctx->wait_since)
			     ? now - tctx->wait_since : 0,
		     tctx->last_cpu, tctx->home_cpu, tctx->avg_run_ns,
		     tctx->standing_runs, !tctx->ran_since_wake, tctx->sync_wake,
		     tctx->fanout_wake, tctx->dispatch_path, p->nr_cpus_allowed);
}

// EXIT_TASK: A DYING TASK LEAVES WHATEVER QUEUE ITS CLOCK STILL HAS IT ON.
// BPF_F_NO_PREALLOC TASK STORAGE FREES task_ctx ITSELF.
void BPF_STRUCT_OPS(panda_exit_task, struct task_struct *p,
		    struct scx_exit_task_args *args)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (!tctx)
		return;
	qclock_depart(tctx, bpf_ktime_get_ns(), false);
}

// QUIESCENT: TASK GOES TO SLEEP. IT LEAVES ITS QUEUE UNRUN AND ITS WAIT ENDS.
void BPF_STRUCT_OPS(panda_quiescent, struct task_struct *p,
		    u64 deq_flags)
{
	struct task_ctx *tctx = lookup_task_ctx(p);
	if (tctx) {
		qclock_depart(tctx, bpf_ktime_get_ns(), false);
		// A SLEEPING TASK IS NOT QUEUE-WAITING. WITHOUT THIS, A TASK QUEUED,
		// DEQUEUED UNRUN (SETAFFINITY / CANCELLED WAKE) AND THEN SLEPT COMES
		// BACK HOLDING A SECONDS-OLD CLAIM AND SORTS AHEAD OF THE MACHINE.
		tctx->wait_since = 0;
	}
}

// CPU RELEASE: RESCUE STRANDED TASKS WHEN RT/DL PREEMPTS OUR CPU.
// CALLED WHEN THE KERNEL TAKES A CPU AWAY FROM SCHED_EXT (DEADLINE
// SERVER, RT CLASS). WITHOUT THIS, TASKS THAT dispatch() MOVED TO
// THE LOCAL DSQ VIA scx_bpf_dsq_move_to_local() GET STUCK, TRIGGERING
// THE WATCHDOG.
void BPF_STRUCT_OPS(panda_cpu_release, s32 cpu,
		    struct scx_cpu_release_args *args)
{
	// PORTABLE CALL: compat.bpf.h's scx_bpf_reenqueue_local() IS void WHICHEVER
	// FORM THE KERNEL CARRIES, AND THE NEWER FORMS RETURN NOTHING, SO THE COUNT
	// THE OLDEST RETURNS IS NOT READ -- THE RE-ENQUEUE STILL HAPPENS, BUT THE
	// nr_reenqueue STAT IS NOT PORTABLY COUNTABLE HERE.
	// THE BUDGET IS PER TARGET CPU AND THE FALLBACK IS UNCONDITIONAL. A NEGATIVE
	// cpu CARRIES NO SLOT TO CHARGE, SO IT REENQUEUES RATHER THAN BEING DROPPED
	// -- THE THROTTLE BOUNDS A RATE, NEVER A TASK'S ONLY RESCUE.
	if (cpu >= 0) {
		// THE RE-ENQUEUE IS FOR WHAT STANDS BEHIND THE TASK THE HIGHER CLASS
		// PREEMPTED: A WAKE HANDED OFF OR CUT ONTO THIS CPU, WHICH NOW WAITS ON
		// A CLASS THAT ANSWERS TO NO KICK. THE PREEMPTED TASK IS current HERE,
		// THE KERNEL LEAVES IT AT THE HEAD OF THE LOCAL DSQ WHILE IT HAS SLICE,
		// AND IT KEEPS THAT HEAD (enqueue's TOP). WITH NOTHING BEHIND IT THE
		// CALL MOVES NOTHING: IT TOOK THAT ONE TASK OFF THE DSQ AND PUT IT
		// BACK, INSIDE THE SWITCH TO THE TASK TAKING THE CPU AND BEFORE THAT
		// TASK RAN, 105 TIMES A SECOND ON A STEAM DECK IN PLAY.
		struct task_struct *prev = bpf_get_current_task_btf();
		struct scx_dispatch_q *pq = prev->scx.dsq;
		u32 held = (pq && pq->id == SCX_DSQ_LOCAL) ? 1 : 0;
		if ((u32)scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu) <= held)
			return;
		u32 c = cpu_slot((u32)cpu);
		u64 now = bpf_ktime_get_ns();
		u64 cr = reenq_credit[c] + (now - reenq_last[c]);
		if (cr > REENQ_BURST_NS)
			cr = REENQ_BURST_NS;
		reenq_last[c] = now;
		if (cr >= REENQ_MIN_INTERVAL_NS) {
			reenq_credit[c] = cr - REENQ_MIN_INTERVAL_NS;
			scx_bpf_reenqueue_local();   // BUDGET ALLOWS: MIGRATE LOCAL TASKS
		} else {
			reenq_credit[c] = cr;        // THROTTLED: LEAVE TASKS LOCAL
		}
	} else {
		scx_bpf_reenqueue_local();
	}
}

// CPU HOTPLUG CALLBACKS
// SUSPEND/RESUME: KERNEL PM CALLS scx_bypass(true) BEFORE SUSPEND,
// DEQUEUES ALL TASKS FROM BPF DSQs. CPUs GO OFFLINE ONE BY ONE.
// ON RESUME, CPUs COME BACK, scx_bypass(false), BPF TAKES OVER.
// STALE TIMESTAMPS AND COUNTERS FROM PRE-SUSPEND CAUSE THE DISPATCH
// WATERFALL TO MALFUNCTION FOR 30-40s POST-RESUME, STARVING
// LATENCY-CRITICAL TASKS UNTIL THE WATCHDOG KILLS THE SCHEDULER.
// FIX: CLEAR PER-CPU AND GLOBAL STATE ON HOTPLUG TRANSITIONS.

// THE LOADER POLLS THE ONLINE SET, RE-DERIVES THE TOPOLOGY OVER IT AND
// PUBLISHES A NEW topo.generation, WHICH apply_tau_scaling() PICKS UP. THESE
// CALLBACKS RUN BEFORE THE LOADER HAS WRITTEN ANYTHING, SO THEY DO NOT ASK FOR
// A RE-DERIVATION: ONE FORCED HERE READ THE OLD TOPOLOGY AND MARKED IT
// APPLIED, AND A NEW TOPOLOGY WITH THE SAME tau WAS THEN NEVER APPLIED.
void BPF_STRUCT_OPS(panda_cpu_online, s32 cpu)
{
	if ((u32)cpu < nr_cpu_ids)
		cpu_up[cpu_slot((u32)cpu)] = true;
}

void BPF_STRUCT_OPS(panda_cpu_offline, s32 cpu)
{
	if ((u32)cpu < nr_cpu_ids)
		cpu_up[cpu_slot((u32)cpu)] = false;

	// THE OSCILLATOR'S FEEDBACK IS STALE ACROSS A SUSPEND. THE CPU-0 TICK OWNS
	// IT, SO THIS ASKS AND THE TICK RESETS.
	osc_reset_req = true;
}

// TWO OPS FLAGS 6.15 ADDED, GIVEN BY THEIR BITS IN enum scx_ops_flags: A
// vmlinux.h FROM AN EARLIER KERNEL DECLARES NEITHER, AND A BUILD AGAINST ONE
// WOULD NOT COMPILE. THE LOADER CLEARS WHAT THE RUNNING KERNEL DOES NOT CARRY,
// SO THE OBJECT REGISTERS ON EITHER SIDE OF 6.15 WHEREVER IT WAS BUILT.
#define PANDA_OPS_ALLOW_QUEUED_WAKEUP   (1ULL << 5)
#define PANDA_OPS_BUILTIN_IDLE_PER_NODE (1ULL << 6)
// AND ONE 6.14 ADDED, BY ITS BIT FOR THE SAME REASON. WITH IT AND
// SCX_OPS_ENQ_EXITING THE KERNEL HANDS enqueue THE MIGRATION-DISABLED AND THE
// EXITING TASKS IT OTHERWISE PUTS STRAIGHT ON THE LOCAL DSQ WITH ITS DEFAULT
// SLICE. enqueue KEEPS THE FIRST ON ITS OWN CPU, AND NAMES NO TASK BY PID, WHICH
// IS WHAT THE SECOND GUARDS. BEFORE 6.14 THE KERNEL MADE NO SUCH BYPASS AND THE
// LOADER DROPS THE BIT.
#define PANDA_OPS_ENQ_MIGRATION_DISABLED (1ULL << 4)

SCX_OPS_DEFINE(panda_ops,
	       .select_cpu   = (void *)panda_select_cpu,
	       .enqueue      = (void *)panda_enqueue,
	       .dispatch     = (void *)panda_dispatch,
	       .runnable     = (void *)panda_runnable,
	       .running      = (void *)panda_running,
	       .stopping     = (void *)panda_stopping,
	       .tick         = (void *)panda_tick,
	       .enable       = (void *)panda_enable,
	       .quiescent    = (void *)panda_quiescent,
	       .cpu_release  = (void *)panda_cpu_release,
	       .cpu_online   = (void *)panda_cpu_online,
	       .cpu_offline  = (void *)panda_cpu_offline,
	       .init         = (void *)panda_init,
	       .exit_task    = (void *)panda_exit_task,
	       .exit         = (void *)panda_exit,
	       .dump         = (void *)panda_dump,
	       .dump_cpu     = (void *)panda_dump_cpu,
	       .dump_task    = (void *)panda_dump_task,
	       .exit_dump_len = 262144,
	       .flags        = PANDA_OPS_BUILTIN_IDLE_PER_NODE |
			       SCX_OPS_KEEP_BUILTIN_IDLE |
			       PANDA_OPS_ALLOW_QUEUED_WAKEUP |
			       PANDA_OPS_ENQ_MIGRATION_DISABLED |
			       SCX_OPS_ENQ_EXITING,
	       .timeout_ms   = 10000,
	       .name         = "scx_panda");