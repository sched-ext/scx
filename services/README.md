# A Quick Start Guide

This guide provides instructions for running the SCX schedulers as a systemd service and checking its logs.

## Getting Started

At the very beginning, configure the /etc/default/scx file:

- in the SCX_SCHEDULER variable, select the scheduler you are interested in

- in the SCX_FLAGS variable, specify the flags you want to add. To do this, execute and read what flags you can add.

```
scx_SCHEDNAME --help
```

To start the SCX scheduler at boot, you need to run the systemd service as root. Here are the steps:


- Enable the service:

```
systemctl enable scx.service
```

- Start the service:

```
systemctl start scx.service
```

Alternatively, you can use a shortened version of these commands:

```
systemctl enable --now scx.service
```

- To check the status of the service, use the following command:

```
systemctl status scx.service
```

## Override global configuration

It is possible to override the global scx settings using systemd environment
variables `SCX_SCHEDULER_OVERRIDE` and `SCX_FLAGS_OVERRIDE`.

Example:

```
systemctl set-environment SCX_SCHEDULER_OVERRIDE=scx_lavd
systemctl set-environment SCX_FLAGS_OVERRIDE="--slice-max-us 10000"
systemctl restart scx
```

If you want to restore the default value from the `/etc/default/scx` file execute:

```
systemctl unset-environment SCX_SCHEDULER_OVERRIDE
systemctl unset-environment SCX_FLAGS_OVERRIDE
systemctl restart scx
```

## Checking journald Logs


- To view the logs, use the following command:

```
journalctl -u scx.service
```

- To view the logs of the current session use the command

```
journalctl -u scx.service -b 0
```


## Interactive management

[`scxtui`](../tools/scxtui/README.md) is a terminal UI over the catalog
below: it lists the profiles and the schedulers with the running one marked,
starts one with a key, shows what runs now next to what the next start
would run (including any `SCX_SCHEDULER_OVERRIDE` in effect) and the
kernel's own `sched_ext` state, and browses the unit's journal. It runs
as a normal user and goes through `scxcli` for every change.

```
cargo build --release -p scxtui -p scxcli
./target/release/scxtui
```

## The catalog

[`scxcli`](../tools/scxcli/README.md) manages the unit from a catalog of
schedulers: the profiles a user starts with one command, the stable
schedulers grouped by what they are for, the experimental ones, and a
hidden set that needs a configuration of its own. `scxcli start
scx_cosmos` writes
`SCX_SCHEDULER` and `SCX_FLAGS` to `/etc/default/scx` and restarts the
unit; `scxcli get` says which scheduler is running. The catalog ships as
`/usr/share/scx/catalog.json` (`catalog.json` here) and an administrator
overrides it with `/etc/scx/catalog.json`. The contract is in
[CATALOG.md](CATALOG.md).
