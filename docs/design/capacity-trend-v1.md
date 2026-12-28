# Regional temperature trend, version 1

A Commander asks how fast a latitude band warmed over 1975–2024 and how sensitive the fit is to runs of warmer or cooler years. The requesting agent records the public snapshot, band, units and revision. The fixed Rust example computes one block offline using the existing SHA-256 development dependency. No download, mission execution, dispatch or credit is enabled by this example.

Files: `examples/trend.rs`, `README.md`, `CHANGELOG.md`

CT-INPUT: Read a canonical decimal block number 0 through 99 and 50 consecutive year,value rows for 1975 through 2024 from bounded standard input. Each line ends with LF. Values are signed integer hundredths of a degree Celsius from −2000 through 2000. Reject gaps, duplicates, reordered or extra data, leading zeros, negative zero, fractions and unsupported precision. Hash only the 50 ASCII rows including line endings as lowercase SHA-256. The lease separately binds the entire request including the block.

CT-COMPUTE: For index i starting at zero use x = 2i − 49, D = 41650, S = sum(x y), residual r = D y − 833 sum(y) − x S. The fitted slope is S/(5D) °C per decade. For each of 100 replicates starting at 100 times the block number, draw ten circular runs of five residuals with replacement and fixed time axis. Return D S + sum(x r_draw) per replicate in order using checked signed 64-bit arithmetic. Fail the whole block on error.

CT-DRAW: Read bytes of successive SHA-256 digests of ASCII `trend-v1|input_digest|replicate|counter` with decimal indices starting at zero and no padding or newline. Skip bytes 250 through 255. Each accepted byte modulo 50 starts a run. Stop after ten starts or fail after four digests. Results must be independent of clock, worker and lease order.

CT-ACCEPT: Emit one LF-terminated ASCII CSV row with block, input digest, S and 100 numerators. A failed block emits no result. Test all 100 blocks with y[i] = i − 25, S = 20825 and all 10000 numerators equal to 867361250, giving 0.1 °C per decade. Also test a non-linear reference, retries and malformed input. Use the existing locked Cargo example test path.

For a later trial, verify every integer independently before accepting a range once. Reject conflicts and incomplete coverage. Divide pooled sorted ranks 250 and 9750 (one-based) by 5D². Report the middle 95% range as conditional on stationary residuals and the five-year block choice. It excludes measurement uncertainty. A real request, a validated snapshot and a timed trial are still needed.
