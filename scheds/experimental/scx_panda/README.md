# <img src="assets/sched_ext-logo.svg" alt="sched_ext" height="72"> <img src="assets/panda.svg" alt="panda" height="72">

*scx_panda: It's been to Hell and back.*

scx_panda is a Linux CPU scheduler built from discarded ideas and unspent potential. It runs on the kernel's `sched_ext` class, which lets a scheduler written as a BPF program replace the default one while the system is running, and it can be switched off again at any time with no reboot.

It descends from [PANDEMONIUM](https://github.com/wllclngn/PANDEMONIUM), by the same author, and is measured with PANDEMONIUM's benches.

## About

A scheduler decides which thread runs on which CPU, and for how long, when there are more threads than CPUs. scx_panda makes every one of those decisions inside the kernel, in a BPF program written in C. A small Rust program loads it, measures the machine's cache layout once, hands the program a few tables built from that layout and then gets out of the way.

**Every CPU has its own queue, judged by a clock.** A thread that wakes up is seated on one CPU's queue rather than thrown into a shared pile. Each queue keeps a clock of how long its oldest waiter has been waiting, and when that wait passes a target, the running thread is preempted so the waiter gets in. The target comes from CoDel, the same control law that keeps network queues short, so a queue that keeps standing is acted on faster and faster until it drains.

**Distance is a price, not a rule.** Moving a thread to another CPU costs something, more across a cache boundary than within one, and so does waking an idle CPU for it. scx_panda measures both on the machine as it runs: Each CPU keeps the median time a thread handed to it while it idled waits to run, and how much longer a thread's first run there takes after a move than after a stay, for a move from the other thread of the same core, from the same L3 and from another L3. Every placement decision adds those prices to the wait it is trying to avoid, and a thread moves when the move is cheaper than waiting, and not before. The CPUs each search visits are ordered by effective resistance, the way one measures distance in an electrical network, so a waking thread looks for an idle CPU in its own L3 before the rest of the machine. A thread about to block hands its own core to the thread it wakes, where the message it just wrote is still in the caches. A thread that wakes several others at once places them together from its own CPU, idle cores first, rather than searching afresh for each.

**Each thread's habit is remembered.** The scheduler keeps a running average of how long each thread runs before it blocks. When it looks at a busy CPU, it uses the current thread's habit to estimate how soon that CPU frees up, so a seat held by a thread that always blocks in a few hundred microseconds reads as nearly free, and one held by a thread that never blocks reads as taken. The habit is only ever a number in a sum. Nothing is classified, and no thread is sorted into a tier.

Everything else is bookkeeping: The loader fills the tables, refills them if a CPU is plugged in or out, prints counters on request and restarts the program if the kernel asks it to.

## Requirements

- Linux 6.12 or later, built with `CONFIG_SCHED_CLASS_EXT=y`. A kernel that lacks some of the newer sched_ext enumerators still builds; the build names them in a warning and the loader writes them as zero.
- clang 17 or later and Rust 1.91 or later, to build
- bpftool, for the first build on each kernel

## Install

```
./panda.py install --enable
```

That builds the program, installs `/usr/local/bin/scx_panda`, writes a `scx_panda.service` unit, starts it and starts it again on every boot. The binary carries the file capabilities it needs to load without running as root. Everything else you need:

```
./panda.py status       # what is built, what is installed, what is running
./panda.py stop         # back to the kernel's default scheduler
./panda.py start        # scx_panda again (refuses while another sched_ext scheduler is loaded)
./panda.py uninstall    # remove the binary and the unit
./panda.py check        # load the program through the kernel's verifier without attaching it
```

Builds go to `~/.cache/panda-build`, outside the source tree. The first build on a kernel saves that kernel's type information under `~/.cache/panda`, and the loader's constants are taken from the same file, so the program and the values it is given always describe one kernel.

Running it by hand instead: `scx_panda` attaches and runs, `scx_panda -v` prints a counter line every second, `scx_panda --version` names the build. When it exits it prints a summary; if the kernel ever ejects it, the kernel's dump of every queue lands under `/run/scx_panda/dump-<time>.txt`.

## Test

scx_panda is scored with PANDEMONIUM's prism benches from a checkout of PANDEMONIUM in the sibling directory (`PANDEMONIUM_DIR` points elsewhere if needed):

```
./panda.py prism --dev media --iterations 5
```

That runs the media bench with scx_panda as the scheduler under test: A stand-in for a game's threads (a simulation thread fanning jobs out to workers, a render and submit chain, audio and input threads, with and without background load) beside a silent PipeWire stream. It reports the frame rate and its lows, and the audio cycles the stream and its driver missed, which montauk 8.16.0 or later reads from PipeWire itself. `-- --fps` after the arguments runs the frames alone. `prism` passes its arguments through and asks for sudo itself.

A change to the scheduler is never judged by eye. The tree's program is built, installed and run on the media bench and the scale bench:

```
./panda.py measure --iterations 3
```

`measure` builds and installs this tree's program, runs both benches on it alone and prints their tables. Two programs are compared by interleaving them one iteration a round and reading the archives with montauk's population mode (`montauk --analyze --group A=one.prom --group B=other.prom ...`), which reports each metric's effect size and permutation p-value rather than a mean read by eye.

## Export

`catalog/profiles.json` carries the profile that scxcli and scxtui can start the scheduler by once scx's own build of scx_panda is installed; `panda.py install` offers it where scxcli is present. `export_scx.py /path/to/scx` prepares the crate for the scx repository the way PANDEMONIUM's exporter does: On a first import it lands the crate in `scheds/experimental` and lists it as experimental in scx's catalog, and on a later one it replaces the crate where the checkout has it. `--dry-run` shows what it would do without touching cargo or the network. It commits nothing.

## Credits

None of the three ideas is new on its own. What scx_panda adds is the refusal to turn any of them into a rule.

- The queue clock and its target are CoDel: Kathleen Nichols and Van Jacobson, "Controlling Queue Delay", ACM Queue, 2012, and RFC 8289, "Controlled Delay Active Queue Management", by Nichols, Jacobson, McGregor and Iyengar, 2018. The target's motion between its bounds is a damped harmonic oscillator, standard control.
- Distance as effective resistance is resistance distance: D. J. Klein and M. Randić, "Resistance distance", Journal of Mathematical Chemistry, 1993. The spectral side is M. Fiedler, "Algebraic connectivity of graphs", Czechoslovak Mathematical Journal, 1973. The exact small-graph form is the spanning two-forest ratio of Barrett, Evans, Francis, Kempton and Sinkovic, "Spanning 2-Forests and Resistance Distance in 2-Connected Graphs" (arXiv:1901.00053, 2019).
- The run habit is an exponentially weighted moving average of service per run, standard practice in schedulers for decades; no novelty is claimed for it, only for reading it as a price and never as a class.
- Pricing a move by what it is measured to cost follows Stolet, Peter and Kaufmann, "Idle Cycles Are Not Wasted Cycles" (arXiv:2607.16408, 2026), for the price of waking an idle core, and Ng, Livneh, O'Grady, Don, Ding, Grossman, Otero, Kennelly, Lo and Villavieja, "Affinity Tailor: Dynamic Locality-Aware Scheduling at Scale" (arXiv:2604.27915, 2026), for the remote fetches and cold predictors a move costs against the queueing it saves.
- A blocking thread handing its core to the thread it wakes, and the reply handing it back, is Grouper's: Kazemi and others, "Grouper: Scheduling Groups for Multi-Tenant Microsecond-Scale Microservices" (arXiv:2609.14123, 2026).
- Placing a thread's wakes as one batch follows Lozi and Lawall, "Lightning-Speed Futexes" (arXiv:2612.03917, 2026), on what waking many costs the thread that wakes them, and Weng and Wang, "Achieving Zero Asymptotic Queueing Delay for Parallel Jobs" (arXiv:2004.02081, 2020), on placing a job's tasks as one batch.
- sched_ext is the Linux kernel's extensible scheduler class by Tejun Heo, David Vernet and the sched-ext contributors; the BPF program is written against scx's common headers, which keep their own copyright.
- The mechanisms themselves come from PANDEMONIUM's record, the author's earlier scheduler, and from silica, the author's record before it: What converged there was kept, what the record said failed was not rebuilt.
### Images

Both images at the top belong to other projects and are not covered by this repository's license. Each SVG carries the same citation inside it.

- **sched_ext logo**, the mark alone. Owner: The sched_ext project, [sched-ext.com](https://sched-ext.com/). Source: [sched-ext.com/img/scx_Logo_Color.svg](https://sched-ext.com/img/scx_Logo_Color.svg), whose repository is [sched-ext/sched-ext.com](https://github.com/sched-ext/sched-ext.com), licensed GPL-2.0; the project states no separate artwork license or author. Retrieved 2026-11-06. Stored as `assets/sched_ext-logo.svg` with the embedded print colour profile and editor metadata removed and the drawing unchanged. It marks what this scheduler runs on.
- **Panda face**, Unicode U+1F43C, from Google's [Noto Emoji](https://github.com/googlefonts/noto-emoji), release [v2.042](https://github.com/googlefonts/noto-emoji/releases/tag/v2.042), file `svg/emoji_u1f43c.svg`. Owner: Google LLC, the Noto Emoji project. License: [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0), the license the project's README places its image resources under; its text is `assets/LICENSE-noto-emoji`. Retrieved 2026-11-06. Stored as `assets/panda.svg` with the drawing unchanged. It is this project's mark.

## License

GPL-2.0-only. Copyright (c) 2026 Will Clingan.
