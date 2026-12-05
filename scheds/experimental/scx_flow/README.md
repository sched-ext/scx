# scx_flow

## What

scx_flow is a knob-free latency score scheduler on sched_ext. Each LLC owns one kernel virtual deadline DSQ for shared tasks and each CPU owns one for pinned tasks, plus one fallback FIFO DSQ. Wakeups inherit scores between wakers and workers with log scale runtime compression, and long bursts cost more virtual time. Placement claims idle cores atomically (largest L3 for critical tasks > core group > LLC > node) with direct local dispatch on won idle CPUs and in place slice continuation. Each CPU splits a ten millisecond budget over the tasks waiting for it, with a boost for long frame runs, and a timer ends every slice on time whatever the tick rate. Urgent tasks shorten a peer's slice and interrupt its CPU, and a thread that calls sched_yield() hands its CPU to a task due first. CPUs that recently ran a latency critical task are kept out of deep idle states. Active cores run at maximum frequency and idle cores decay to half on a timer. On hybrid processors, latency critical tasks prefer the fast cores and tasks that compute for long prefer the slow ones.

## Typical Use Cases

- Latency sensitive work, such as audio editing.
- Desktop use, such as gaming with browser tabs open.
- Batch work, such as compiling and rendering.

> [!TIP]
> Start scx_flow with `--helicoprion` to try the helicoprion mode. This mode is for research into whether it benefits users more than running without it. User feedback may be shared with other developers to help improve other schedulers and, where possible, the [helicoprion](https://github.com/Seafoam-Labs/helicoprion) benchmark itself.

## Limitations

- Hotplug reloads it.
- Linux 7.2 or newer is recommended.

## Credits

scx_flow is made possible by the support we received from the sched_ext community. Credit goes to the developers and contributors whose work inspired it and who helped with its development.
