# Windows CPU qualification receipt, 2026-12-10 (REX; GCP VM, exact source a199be3a7ce60467ecb818fd58a28f4c5817e7d1)

Tool: platform/windows/qualify_cpu.rs, sha256 fb467faebe30fe10e02741312fc5a20a6581ceefac5882197286402c6c1bb276. It is DEEP's d594487e plus two REX patches: (1) the child command line closed its quote after the arguments (so --spin never ran); (2) a poll-period metric (largest gap between two consecutive Job accounting samples), reported as poll_period_us_max and observe_stop_with_period_us_max (= period + stop latency). Run: rustc --edition 2021 -O qualify_cpu.rs; qualify_cpu.exe --rate 5000 --trials 300 --limit 250000.
Host: GCP e2-standard-4, Windows Server 2022 build 20348, 4 vCPU, user SYSTEM, process launched via WMI so it is NOT in a Job (IsProcessInJob false). VM wq-a199be3a-202612100241 created 02:41:32Z, deleted 03:16:39Z, listing empty 03:16:50Z.

| run | observe_stop max us | poll period max us | burst max us | effective bp (cap 5000) |
|---|---|---|---|---|
| job3 (tool v1, no period metric) | 4088 | - | 46875 | 6054 |
| job4 (v1 + period patch) | 5260 | 217220 | 500000 | 5583 |
| job5 (v2) | 24458 | 223179 | 546875 | 5565 |
| job6 (v2) | 16755 | 220743 | 531250 | 5440 |
| job7 (v2) | 4761 | 206084 | 484375 | 5350 |
| job8 (v2, fed the gate) | 7903 | 23452 | 46875 | 5985 |

Worst of the five runs that carry the period metric (job4..job8) x2, the rule ATLAS set: observe+stop = 2 x 247,637 = 495,274 us (job5), burst = 2 x 546,875 = 1,093,750 us (job5). The gate passed (job8) at the QUIET envelope 62,710 / 93,750 us (2 x job8); it was NOT re-run at the worst-of envelope.
Rate readback 5000 bp in every run; processors 4.

Gate result (job8.log): qualified_fixed_worker_full_local_turn: trial_turn=1 measured_cpu_us=171875 remaining_cpu_us=49828125; trial_turn=2 measured_cpu_us=125000 remaining_cpu_us=49703125; 1 passed 0 failed. Inputs: reserved 20,000,000, total 50,000,000, memory 536,870,912, worker sha256 2b71bb7be648ee8ef515945d170d33101a4a777b79ed629a452c907d05dc2714 (built on the VM from the exact tree).
Same VM, same source (job1.log): ROOT 92 passed 0 failed 1 ignored; adapter 62+1 passed; fixed-worker release build OK.
FINDING: the test must be run as its exe directly, not through cargo test: cargo runs it inside its own Job object and unnested() refuses (diagnostic: DIAG line 496 ProvenStopped from JobGuard::qualified under cargo test, job7). Under hosted windows-latest the runner is also inside a Job (run 48456631530, in_job=True).

| file | bytes | sha256 |
|---|---|---|
| receipts_20261210/boot.log | 1037 | 90c63ee64c36f3de88fb0742ea86f22459a000d4e53605cddb046e7b29f1b99c |
| receipts_20261210/job1.log | 3074 | 91ee40c4580cd5f0bc9f96b1aabacc6d626820f430ed651b790d673ad66fdd07 |
| receipts_20261210/job3.log | 6570 | 181a6145bdd76cbb69de57dc8b85c6beb1afad55b1b66cb7dbbde2110b8ef4f0 |
| receipts_20261210/job4.log | 6880 | bee9f0d22b9015ff52c7124fc5e936bf07ca46a5ea54e560a9673daea7818cb9 |
| receipts_20261210/job5.log | 6874 | 806fc99b9704e9470b521d4147c891c5051502e66c65c66a929a542d0e08682c |
| receipts_20261210/job6.log | 10742 | 1f337706e492edac64f4a5bb03f3b4b5db0235ff3b4f69022e8ecdcbf3d14835 |
| receipts_20261210/job7.log | 10954 | 8b888f556cc2ff283282ae10d3a170bcca37ce6eea67805b4e63deed3ba8ff87 |
| receipts_20261210/job8.log | 7136 | a227cedda39b6bf14271d7bffb0c33ae5f2139017ac555a4c932bbf54ef0dbb1 |
