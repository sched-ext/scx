#!/usr/bin/env python3
"""Small interleaving model of Cake's pool unserved-heal path.

Starting from stale unserved=2, pending=0 (produced by two cake_quiescent
retires), two concurrent healers race with two pool inserts:
- Separate words: healer 0 reads u=2 and pending==0, stalls while healer 1
  zeroes unserved and two inserts restore unserved=2, pending=2; healer 0's
  CAS(unserved: 2 -> 0) succeeds by ABA and restores only +1, leaving
  unserved=1 < depth=2 (stranding a task once one serve runs).
- Packed 64-bit word (hi32=pending, lo32=unserved): CAS checks both lanes
  atomically, so stale (0, 2) can never match (2, 2).
"""
from collections import deque


def explore(packed):
    # State: (h0_pc, h0_obs, h1_pc, h1_obs, ins_done, pending, unserved, depth)
    initial = (0, None, 0, None, 0, 0, 2, 0)
    queue = deque([(initial, ())])
    visited = {initial}
    bad = []

    while queue:
        state, trace = queue.popleft()
        h0, o0, h1, o1, ins, pend, uns, depth = state
        if uns < depth:
            bad.append(trace + (f"VIOLATION: unserved={uns} < depth={depth} (pending={pend})",))
            continue

        successors = []

        # Up to 2 atomic pool inserts (each increments pending, unserved, and depth).
        if ins < 2:
            successors.append((
                (h0, o0, h1, o1, ins + 1, pend + 1, uns + 1, depth + 1),
                f"insert T{ins + 1} -> pending={pend + 1} unserved={uns + 1} depth={depth + 1}",
            ))

        # Step either healer (0 or 1).
        for idx, (pc, obs) in enumerate(((h0, o0), (h1, o1))):
            def mk(npc, nobs, npend, nuns):
                if idx == 0:
                    return (npc, nobs, h1, o1, ins, npend, nuns, depth)
                return (h0, o0, npc, nobs, ins, npend, nuns, depth)

            if pc == 0:
                if packed:
                    if uns and pend == 0:
                        successors.append((mk(1, (pend, uns), pend, uns),
                                           f"healer{idx} reads counts=({pend},{uns})"))
                    else:
                        successors.append((mk(3, None, pend, uns),
                                           f"healer{idx} skips heal on ({pend},{uns})"))
                else:
                    if uns:
                        successors.append((mk(1, uns, pend, uns),
                                           f"healer{idx} reads unserved={uns}"))
                    else:
                        successors.append((mk(3, None, pend, uns),
                                           f"healer{idx} sees unserved=0"))
            elif pc == 1:
                if packed:
                    if (pend, uns) == obs:
                        successors.append((mk(3, None, 0, 0),
                                           f"healer{idx} packed CAS({obs} -> (0,0)) SUCCEEDS"))
                    else:
                        successors.append((
                            mk(3, None, pend, uns),
                            f"healer{idx} packed CAS({obs}) FAILS on ({pend},{uns})",
                        ))
                else:
                    if pend == 0:
                        successors.append((mk(2, obs, pend, uns),
                                           f"healer{idx} checks !pending (TRUE)"))
                    else:
                        successors.append((mk(3, None, pend, uns),
                                           f"healer{idx} checks !pending (FALSE, pending={pend})"))
            elif pc == 2:
                # Separate-word CAS(&unserved, obs, 0), then if pending != 0 add +1.
                if uns == obs:
                    if pend == 0:
                        successors.append((
                            mk(3, None, pend, 0),
                            f"healer{idx} CAS(unserved:{obs}->0) SUCCEEDS, !pending",
                        ))
                    else:
                        successors.append((
                            mk(3, None, pend, 1),
                            f"healer{idx} CAS(unserved:{obs}->0) ABA! pending={pend} -> unserved=1",
                        ))
                else:
                    successors.append((
                        mk(3, None, pend, uns),
                        f"healer{idx} CAS(unserved:{obs}->0) FAILS on unserved={uns}",
                    ))

        for nxt, event in successors:
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, trace + (event,)))

    return len(visited), bad


if __name__ == "__main__":
    old_states, old_bad = explore(False)
    fixed_states, fixed_bad = explore(True)
    assert old_bad, "The model must reproduce the separate-word ABA credit loss."
    assert not fixed_bad, fixed_bad
    print(f"CONFIRMED: separate-word heal loses unserved credits via ABA ({old_states} states).")
    print("\n".join("  " + step for step in old_bad[0]))
    print(
        f"PASS: packed 64-bit counts CAS excludes ABA credit loss in all {fixed_states} states."
    )
