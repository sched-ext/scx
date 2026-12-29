// PANDEMONIUM CHAOS PRIMITIVES
// PURE-RUST RAW-WINDOW STATISTICS USED BY THE ADAPTIVE LAYER.

// EVERY MEASURE IS COMPUTED FROM THE RAW SAMPLE WINDOW EACH CALL. NO
// ACCUMULATOR CARRIES STATE BETWEEN TICKS.

// HVG MEAN DEGREE / HVG ENTROPY (LUQUE-LACASA 2009): TWO STATISTICS OF
// THE HORIZONTAL VISIBILITY GRAPH'S DEGREE DISTRIBUTION.
//   - MEAN DEGREE LAMBDA = <k>. IID RANDOM SEQUENCES SATURATE AT 4 - 2/N (-> 4
//     IN THE LIMIT). A SEQUENCE OF PERIOD T READS 4 - 2/T: 2 FLAT, 3 AT T = 2.
//   - SHANNON ENTROPY S OVER THE DEGREE DISTRIBUTION. IID HAS THE EXACT
//     CLOSED FORM P(k) = (1/3)*(2/3)^(k-2), k >= 2, GIVING
//     S_IID = LN(3) + 2*LN(3/2) ~= 1.910.
// LN(3/2) IS THE CHARACTERISTIC EXPONENT OF THAT DISTRIBUTION, NOT AN
// ENTROPY THRESHOLD. LAMBDA IS THE PRIMARY REGIME DISCRIMINATOR AND
// ENTROPY THE CORROBORATOR.
//
// BANDT-POMPE PERMUTATION ENTROPY, D=3 (BANDT-POMPE 2002): SHANNON
// ENTROPY OF THE ORDINAL-PATTERN DISTRIBUTION OF LENGTH-3 SUB-WINDOWS,
// NORMALIZED TO [0, 1] BY LN(6). 0 IS MONOTONIC OR PERIODIC, 1 IS
// MAXIMALLY DISORDERED.
//
// THE TWO ARE COMPLEMENTARY, AND BOTH READ ORDER ALONE. THE HVG SEES AS
// FAR AS THE NEXT LARGER SAMPLE, BANDT-POMPE THREE SAMPLES AT A TIME.

// CRITICAL VALUES

// HVG MEAN-DEGREE THRESHOLDS. IID RANDOM SATURATES AT 4 - 2/N; A FLAT
// SEQUENCE READS 2 AND ONE OF PERIOD 4 ALREADY 3.5. PERIODIC_MAX, WHICH
// ONLY A NEARLY FLAT WINDOW STAYS UNDER, IS THE QUIESCENCE GATE'S, AND
// CHAOTIC_MIN, FROM WHICH THE REGIME MAY READ MIXED, detect_regime'S.
pub const HVG_LAMBDA_PERIODIC_MAX: f64 = 2.6;
pub const HVG_LAMBDA_CHAOTIC_MIN: f64 = 3.4;

// BANDT-POMPE D=3 PATTERN COUNT.
pub const BP_D3_PATTERNS: usize = 6;

// LN(6): NORMALIZATION FACTOR FOR BP D=3 PERMUTATION ENTROPY.
const LN_BP_D3: f64 = 1.791_759_469_228_055;

// HIGH PERMUTATION-ENTROPY THRESHOLD. ABOVE THIS THE ORDINAL DYNAMICS
// LOOK MAXIMALLY DISORDERED ON THE WINDOW; THE ADAPTIVE LAYER USES IT
// AS A "WORKLOAD IS UNPREDICTABLE THIS WINDOW" SIGNAL.
pub const BP_H_HIGH: f64 = 0.85;

// RQA (RECURRENCE QUANTIFICATION ANALYSIS) DETERMINISM.
// DET IS THE FRACTION OF RECURRENCE POINTS THAT LIE ON DIAGONAL LINE
// SEGMENTS. A DETERMINISTIC / STEADY SIGNAL REVISITS PHASE-SPACE
// NEIGHBORHOODS ALONG DIAGONALS (DET -> 1); AN IID SIGNAL SCATTERS
// RECURRENCE POINTS WITH NO DIAGONAL STRUCTURE (DET -> 0).
// THE ADAPTIVE QUIESCENCE GATE PAIRS HIGH DET WITH HVG LAMBDA IN THE
// PERIODIC BAND TO DETECT "STOP RETUNING" STEADY STATE.

// DELAY-EMBEDDING DIMENSION. 3-D VECTORS WITH UNIT DELAY -- MATCHES
// THE D=3 ORDINAL SCALE USED BY BANDT-POMPE.
pub const RQA_EMBED_DIM: usize = 3;

// RECURRENCE THRESHOLD AS A FRACTION OF THE WINDOW STANDARD DEVIATION:
// eps = RQA_THRESH_STD_FRAC * sigma. 0.20 IS THE STANDARD RQA DEFAULT
// BAND FOR SHORT SERIES.
pub const RQA_THRESH_STD_FRAC: f64 = 0.20;

// MINIMUM DIAGONAL-LINE LENGTH COUNTED AS DETERMINISM (RQA l_min).
pub const RQA_LMIN: usize = 2;

// DET AT OR ABOVE THIS = DETERMINISTIC / STEADY. CONSUMED BY THE
// ADAPTIVE QUIESCENCE GATE.
pub const RQA_DET_STEADY_MIN: f64 = 0.90;

// BELOW THIS WINDOW FILL, rqa_det RETURNS None (INSUFFICIENT DATA). 64 IS
// WHERE sublimation's rqa LENS FIRST REPORTS; AT 63 IT IS UNAVAILABLE. THE
// ADAPTIVE LOOP GIVES IT A 64-SAMPLE idle WINDOW OF ITS OWN.
pub const RQA_MIN_SAMPLES: usize = 64;

// RAW WINDOW
// FIXED-SIZE RING BUFFER OF f64 SAMPLES. NO HEAP ALLOC AT STEADY STATE.
// SEMANTICS:
//   - PUSH IS O(1)
//   - SAMPLES ARE READ IN INSERTION ORDER (OLDEST FIRST)
//   - UNFILLED SLOTS ARE NOT YIELDED
//   - len() == 0 UNTIL FIRST PUSH; AT MOST N AFTER N PUSHES

#[derive(Clone, Debug)]
pub struct RawWindow<const N: usize> {
    buf: [f64; N],
    head: usize,
    filled: usize,
    // HOW MANY OF THE NEWEST SAMPLES THE WINDOW HOLDS, AT MOST N. A WINDOW
    // THAT SPANS TIME SETS IT FROM THE SAMPLE RATE.
    span: usize,
}

impl<const N: usize> Default for RawWindow<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RawWindow<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0.0; N],
            head: 0,
            filled: 0,
            span: N,
        }
    }

    pub fn push(&mut self, x: f64) {
        self.buf[self.head] = x;
        self.head = (self.head + 1) % N;
        if self.filled < self.span {
            self.filled += 1;
        }
    }

    // HOLD THE NEWEST w SAMPLES (1..=N). SHRINKING DROPS THE OLDEST AT ONCE;
    // GROWING FILLS FROM THE PUSHES THAT FOLLOW.
    pub fn set_span(&mut self, w: usize) {
        self.span = w.clamp(1, N);
        if self.filled > self.span {
            self.filled = self.span;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.filled == 0
    }

    // YIELD SAMPLES IN INSERTION ORDER (OLDEST -> NEWEST).
    pub fn iter(&self) -> RawWindowIter<'_, N> {
        // THE OLDEST HELD SAMPLE SITS filled SLOTS BEHIND head, WRAPPED OR NOT.
        let start = (self.head + N - self.filled) % N;
        RawWindowIter {
            win: self,
            pos: 0,
            start,
        }
    }
}

pub struct RawWindowIter<'a, const N: usize> {
    win: &'a RawWindow<N>,
    pos: usize,
    start: usize,
}

impl<'a, const N: usize> Iterator for RawWindowIter<'a, N> {
    type Item = f64;
    fn next(&mut self) -> Option<f64> {
        if self.pos >= self.win.filled {
            return None;
        }
        let idx = (self.start + self.pos) % N;
        self.pos += 1;
        Some(self.win.buf[idx])
    }
}

// MEAN / MIN / MAX HELPERS

#[allow(dead_code)]
pub fn mean<const N: usize>(w: &RawWindow<N>) -> f64 {
    if w.filled == 0 {
        return 0.0;
    }
    let mut s = 0.0;
    for x in w.iter() {
        s += x;
    }
    s / w.filled as f64
}

// SAMPLE STANDARD DEVIATION. None BELOW TWO SAMPLES.
pub fn stdev<const N: usize>(w: &RawWindow<N>) -> Option<f64> {
    if w.filled < 2 {
        return None;
    }
    let m = mean(w);
    let mut ss = 0.0;
    for x in w.iter() {
        ss += (x - m) * (x - m);
    }
    Some((ss / (w.filled - 1) as f64).sqrt())
}

// HORIZONTAL VISIBILITY GRAPH
//
// FOR A SEQUENCE x_1..x_N, NODES i AND j (i < j) ARE HVG-CONNECTED IFF
// x_k < min(x_i, x_j) FOR ALL i < k < j. ADJACENT NODES (j = i+1) ARE
// ALWAYS CONNECTED.
//
// hvg_degrees BUILDS THE DEGREE VECTOR ONCE; hvg_stats DERIVES BOTH
// LAMBDA AND ENTROPY FROM IT IN A SINGLE O(N^2) PASS.
//
// BRUTE-FORCE O(N^2). AT N = 256 (DEPTH_WIN, THE LAYER's WINDOW) THIS IS
// UNDER 33K PAIRS, DONE ONCE PER SECOND.

fn hvg_degrees<const N: usize>(w: &RawWindow<N>) -> Option<([u32; N], usize)> {
    let n = w.filled;
    if n < 3 {
        return None;
    }

    let mut s: [f64; N] = [0.0; N];
    let mut k = 0;
    for x in w.iter() {
        s[k] = x;
        k += 1;
    }

    let mut deg: [u32; N] = [0; N];
    for i in 0..n {
        let mut blocker = f64::NEG_INFINITY;
        for j in (i + 1)..n {
            let limit = s[i].min(s[j]);
            if j == i + 1 || blocker < limit {
                deg[i] += 1;
                deg[j] += 1;
            }
            if s[j] > blocker {
                blocker = s[j];
            }
        }
    }
    Some((deg, n))
}

// AMORTIZED LAMBDA + ENTROPY. ONE O(N^2) PASS BUILDS THE DEGREE VECTOR;
// BOTH STATISTICS DERIVE FROM IT.
pub fn hvg_stats<const N: usize>(w: &RawWindow<N>) -> (f64, f64) {
    let (deg, n) = match hvg_degrees(w) {
        Some(v) => v,
        None => return (0.0, 0.0),
    };

    let mut sum: u64 = 0;
    let mut hist: [u32; N] = [0; N];
    for d in deg.iter().take(n) {
        sum += *d as u64;
        let bucket = (*d as usize).min(n - 1);
        hist[bucket] += 1;
    }
    let lambda = sum as f64 / n as f64;

    let total = n as f64;
    let mut entropy = 0.0;
    for c in hist.iter().take(n) {
        if *c == 0 {
            continue;
        }
        let p = *c as f64 / total;
        entropy -= p * p.ln();
    }
    (lambda, entropy)
}

// BANDT-POMPE PERMUTATION ENTROPY (D=3)
//
// SLIDE A LENGTH-3 WINDOW. FOR EACH (a, b, c) MAP TO ONE OF SIX ORDINAL
// PATTERNS BY THE RANK ORDER. BUILD THE EMPIRICAL DISTRIBUTION AND
// RETURN H / LN(6) IN [0, 1].
//
// TIES ARE BROKEN BY POSITION (b > a IFF b STRICTLY GREATER, ELSE a > b).
// IID RANDOM SAMPLES YIELD H ~= 1; PERIODIC OR MONOTONIC YIELD H << 1.
pub fn bandt_pompe_d3<const N: usize>(w: &RawWindow<N>) -> f64 {
    let n = w.filled;
    if n < 3 {
        return 0.0;
    }

    // INLINED RING WALK: WE NEED THREE CONSECUTIVE SAMPLES.
    let mut counts = [0u32; BP_D3_PATTERNS];
    let mut total = 0u32;

    // COLLECT INTO LINEAR BUFFER ONCE: N f64 ON THE STACK, 2 KB AT N = 256.
    let mut s: [f64; N] = [0.0; N];
    let mut k = 0;
    for x in w.iter() {
        s[k] = x;
        k += 1;
    }

    for i in 0..(n - 2) {
        let a = s[i];
        let b = s[i + 1];
        let c = s[i + 2];
        // BREAK TIES BY POSITION (POSITIONAL ORDER WHEN VALUES EQUAL).
        let pattern = match (a < b, b < c, a < c) {
            (true, true, true) => 0,    // a < b < c
            (true, false, true) => 1,   // a < c <= b
            (true, false, false) => 2,  // c <= a < b
            (false, true, true) => 3,   // b <= a < c
            (false, true, false) => 4,  // b < c <= a
            (false, false, false) => 5, // c <= b <= a
            (true, true, false) => 1,   // DEGENERATE TIE: TREAT AS PATTERN 1
            (false, false, true) => 4,  // DEGENERATE TIE: TREAT AS PATTERN 4
        };
        counts[pattern] += 1;
        total += 1;
    }

    if total == 0 {
        return 0.0;
    }

    let denom = total as f64;
    let mut h = 0.0;
    for c in counts.iter() {
        if *c == 0 {
            continue;
        }
        let p = *c as f64 / denom;
        h -= p * p.ln();
    }
    h / LN_BP_D3
}

// RQA DETERMINISM (DET), AFTER MARWAN ET AL. 2007, RECURRENCE PLOTS FOR THE
// ANALYSIS OF COMPLEX SYSTEMS.
//
// DELAY-EMBED THE WINDOW INTO RQA_EMBED_DIM-D VECTORS WITH UNIT DELAY,
// BUILD THE RECURRENCE MATRIX UNDER A CHEBYSHEV (L-INFINITY) BALL OF
// RADIUS eps = RQA_THRESH_STD_FRAC * sigma, AND RETURN THE FRACTION OF
// OFF-DIAGONAL RECURRENCE POINTS THAT LIE ON DIAGONAL RUNS OF LENGTH
// >= RQA_LMIN.
//
// RETURNS Some(DET) IN [0, 1], OR None WHEN THE WINDOW HAS FEWER THAN
// RQA_MIN_SAMPLES FILLED SLOTS -- THE QUIESCENCE GATE MUST NOT FREEZE
// ON A HALF-FILLED WINDOW.
//
// BRUTE-FORCE O(N^2), SAME COST CLASS AS hvg_degrees. AT N <= 64 THIS
// IS UNDER 4K COMPARISONS, DONE ONCE PER SECOND.

// CHEBYSHEV (L-INFINITY) DISTANCE BETWEEN TWO 3-D EMBEDDED POINTS.
fn chebyshev3(a: &[f64; RQA_EMBED_DIM], b: &[f64; RQA_EMBED_DIM]) -> f64 {
    let mut m = 0.0;
    for k in 0..RQA_EMBED_DIM {
        let d = (a[k] - b[k]).abs();
        if d > m {
            m = d;
        }
    }
    m
}

pub fn rqa_det<const N: usize>(w: &RawWindow<N>) -> Option<f64> {
    let n = w.filled;
    if n < RQA_MIN_SAMPLES {
        return None;
    }

    // COPY WINDOW INTO ORDER-PRESERVING SLICE FOR INDEXED ACCESS.
    let mut s: [f64; N] = [0.0; N];
    let mut k = 0;
    for x in w.iter() {
        s[k] = x;
        k += 1;
    }

    // MEAN AND STANDARD DEVIATION OVER THE n FILLED SAMPLES.
    let nf = n as f64;
    let mut sum = 0.0;
    for v in s.iter().take(n) {
        sum += *v;
    }
    let mean = sum / nf;
    let mut var = 0.0;
    for v in s.iter().take(n) {
        let d = *v - mean;
        var += d * d;
    }
    let sigma = (var / nf).sqrt();

    // FLAT-WINDOW SPECIAL CASE. A PERFECTLY STEADY SIGNAL HAS sigma = 0;
    // EVERY EMBEDDED POINT RECURS WITH EVERY OTHER. THAT IS FULLY
    // DETERMINISTIC -- RETURN 1.0 DIRECTLY (AND AVOID eps = 0 / A
    // DEGENERATE RECURRENCE MATRIX). A SATURATED COMPUTE WORKLOAD SEATS
    // NO WAKE ON AN IDLE CPU, SO ITS IDLE-HIT SHARE IS ZERO IN EVERY
    // BUCKET: AN EXACTLY-FLAT WINDOW THAT MUST READ AS QUIESCENT.
    if sigma < 1e-9 {
        return Some(1.0);
    }

    let eps = RQA_THRESH_STD_FRAC * sigma;

    // DELAY-EMBED: m = n - (RQA_EMBED_DIM - 1) VECTORS.
    let m = n - (RQA_EMBED_DIM - 1);
    if m < 2 {
        return None;
    }
    let mut emb: [[f64; RQA_EMBED_DIM]; N] = [[0.0; RQA_EMBED_DIM]; N];
    for i in 0..m {
        for d in 0..RQA_EMBED_DIM {
            emb[i][d] = s[i + d];
        }
    }

    // RECURRENCE MATRIX OVER THE m EMBEDDED POINTS.
    let mut rec: [[bool; N]; N] = [[false; N]; N];
    for i in 0..m {
        for j in 0..m {
            rec[i][j] = chebyshev3(&emb[i], &emb[j]) <= eps;
        }
    }

    // WALK EVERY OFF-MAIN DIAGONAL. COUNT TOTAL RECURRENCE POINTS AND
    // THE POINTS THAT BELONG TO DIAGONAL RUNS OF LENGTH >= RQA_LMIN.
    let mut total_rec: u64 = 0;
    let mut diag_rec: u64 = 0;
    // OFFSET o > 0: PAIRS (i, i + o). OFFSET o < 0 IS THE SYMMETRIC
    // MIRROR; THE RECURRENCE MATRIX IS SYMMETRIC SO WE WALK o IN
    // [1, m) AND DOUBLE-COUNT NOTHING BY COUNTING BOTH (i,j) AND (j,i)
    // VIA THE 2x FACTOR -- INSTEAD WE JUST WALK BOTH UPPER AND LOWER
    // EXPLICITLY TO KEEP total_rec CONSISTENT WITH diag_rec.
    for o in 1..m {
        // UPPER DIAGONAL: (i, i + o).
        let mut run: usize = 0;
        for i in 0..(m - o) {
            if rec[i][i + o] {
                total_rec += 1;
                run += 1;
            } else {
                if run >= RQA_LMIN {
                    diag_rec += run as u64;
                }
                run = 0;
            }
        }
        if run >= RQA_LMIN {
            diag_rec += run as u64;
        }
        // LOWER DIAGONAL: (i + o, i).
        run = 0;
        for i in 0..(m - o) {
            if rec[i + o][i] {
                total_rec += 1;
                run += 1;
            } else {
                if run >= RQA_LMIN {
                    diag_rec += run as u64;
                }
                run = 0;
            }
        }
        if run >= RQA_LMIN {
            diag_rec += run as u64;
        }
    }

    if total_rec == 0 {
        return Some(0.0);
    }
    Some(diag_rec as f64 / total_rec as f64)
}

// A PRICED READING: A VALUE AND HOW MUCH IT IS WORTH TRUSTING.
// EACH ESTIMATOR ANSWERS WHEREVER ITS ARITHMETIC IS DEFINED AND REPORTS
// CONFIDENCE SEPARATELY, RATHER THAN REFUSING UNDER A SAMPLE FLOOR. A WINDOW AT
// 7 SAMPLES IS NOT UNKNOWABLE, IT IS WEAKLY KNOWN -- PRICE IT, NEVER BAIL.
// CONFIDENCE RAMPS FROM THE MATHEMATICAL MINIMUM TO THE STATISTICAL FLOOR, AND
// THE CONSUMER MULTIPLIES ITS EFFECT BY IT, SO DATA FLOWS FROM THE FIRST SAMPLE
// THE MATH ALLOWS AND ITS INFLUENCE GROWS WITH THE EVIDENCE.
// THE Option-RETURNING FORMS REMAIN, ANSWERING WHETHER A READING IS COMPUTABLE
// AT ALL, WHICH IS A DIFFERENT QUESTION FROM WHAT IT IS WORTH.
#[derive(Clone, Copy, Debug)]
pub struct Priced {
    pub value: f64,
    // [0, 1]. 0 means computable but on the thinnest possible evidence; 1 means
    // the window carries at least what the old gate demanded.
    pub confidence: f64,
}

impl Priced {
    // Effect scaled by trust: a full-confidence reading moves the knob the whole
    // way, a thin one moves it proportionally. Never a step.
    pub fn weighted(&self, neutral: f64) -> f64 {
        neutral + (self.value - neutral) * self.confidence
    }
}

// Confidence for a window of `filled` samples against the floor that used to
// gate it. Linear: at the mathematical minimum it is near zero, at the old gate
// it is 1. Beyond the gate it stays 1 -- more samples do not make a statistic
// more true than its own definition allows.
fn confidence(filled: usize, math_min: usize, stat_floor: usize) -> f64 {
    if filled <= math_min {
        return 0.0;
    }
    if filled >= stat_floor {
        return 1.0;
    }
    (filled - math_min) as f64 / (stat_floor - math_min) as f64
}

// LAG-1 AUTOCORRELATION (CRITICAL SLOWING DOWN)
//
// EVERY OTHER PRIMITIVE IN THIS MODULE DESCRIBES THE WINDOW THAT
// ALREADY HAPPENED. THIS ONE LEADS. AS A SYSTEM APPROACHES A CRITICAL
// TRANSITION ITS RECOVERY FROM SMALL PERTURBATIONS SLOWS, AND THE
// SLOWING SHOWS UP AS RISING LAG-1 AUTOCORRELATION BEFORE THE
// TRANSITION ITSELF (SCHEFFER 2009; DETECTION LIMITS IN BOETTIGER AND
// HASTINGS 2012). ON A RUNQUEUE-LENGTH SERIES THAT IS THE DIFFERENCE
// BETWEEN SEEING A BURST FORM AND SEEING THAT ONE HAPPENED.
//
// r1 = SUM (x_i - mean)(x_{i+1} - mean) / SUM (x_i - mean)^2, THE
// STANDARD BIASED ESTIMATOR. BIASED IS THE LOWER-VARIANCE CHOICE, AND
// VARIANCE IS WHAT MAKES A SHORT-WINDOW ESTIMATE USELESS.
//   r1 NEAR 0      MEMORYLESS, EACH SAMPLE INDEPENDENT OF THE LAST
//   r1 TOWARD 1    CRITICAL SLOWING, PERTURBATIONS PERSISTING
//   r1 NEGATIVE    OSCILLATION, EACH SAMPLE OVERSHOOTING THE LAST
// ONE MULTIPLY-ACCUMULATE PER SAMPLE. ITS RISE ON RANKS LOWERS THE RESCUE.

// LAG-1 NEEDS ENOUGH PAIRS THAT ONE OUTLIER CANNOT SET THE ANSWER.
pub const ACF1_MIN_SAMPLES: usize = 8;

// Unfloored body -- the priced form supplies its own minimum.
fn lag1_autocorr_raw<const N: usize>(w: &RawWindow<N>) -> Option<f64> {
    let n = w.filled;
    let mut s: [f64; N] = [0.0; N];
    let mut k = 0;
    for x in w.iter() {
        s[k] = x;
        k += 1;
    }
    let nf = n as f64;
    let mut sum = 0.0;
    for v in s.iter().take(n) {
        sum += *v;
    }
    let mean = sum / nf;

    let mut denom = 0.0;
    for v in s.iter().take(n) {
        let d = *v - mean;
        denom += d * d;
    }
    // A FLAT WINDOW HAS NO PERTURBATION TO RECOVER FROM, SO IT CARRIES
    // NO CRITICAL-SLOWING INFORMATION. None, NOT 1.0 -- AN IDLE CPU MUST
    // NOT READ AS MAXIMALLY AUTOCORRELATED AND THEREFORE ABOUT TO TIP.
    if denom < 1e-12 {
        return None;
    }
    let mut numer = 0.0;
    for i in 0..(n - 1) {
        numer += (s[i] - mean) * (s[i + 1] - mean);
    }
    Some((numer / denom).clamp(-1.0, 1.0))
}

// KIM-JO FINITE-SIZE-CORRECTED BURSTINESS.
// THE CLASSICAL B = (sigma - mu) / (sigma + mu) (GOH-BARABASI 2008) DRIFTS
// TOWARD -1 AS n FALLS, SO A SHORT WINDOW READS AS REGULAR WHATEVER IT
// CONTAINS -- DISQUALIFYING HERE, WHERE EVERY WINDOW IS SHORT.
// KIM AND JO (2016) CORRECT FOR FINITE SIZE:
//
//   A_n(r) = (sqrt(n+1) r - sqrt(n-1)) /
//            ((sqrt(n+1) - 2) r + sqrt(n-1))
//
// WITH r = sigma / mu. -1 IS PERFECTLY REGULAR, 0 IS POISSON, +1 IS
// MAXIMALLY BURSTY, AT EVERY n -- WHICH IS WHAT MAKES IT COMPARABLE
// ACROSS WINDOW SIZES. ONE SCALAR SEPARATING BURST-STARVATION (POSITIVE),
// LONGRUN (NEAR ZERO) AND DEADLINE-PACED (NEGATIVE).
// r IS THE CV OF THE GAPS BETWEEN EVENTS. kim_jo_counts_priced READS IT FROM
// ARRIVALS PER BUCKET (r = sqrt(Fano), n = THE ARRIVALS IN THE WINDOW), AND
// THAT FORM SETS EACH DOMAIN's BATCH CEILING.

pub const BURSTINESS_MIN_SAMPLES: usize = 4;

// THE CORRECTION ITSELF.
fn kim_jo_a(nf: f64, r: f64) -> Option<f64> {
    let sp = (nf + 1.0).sqrt();
    let sm = (nf - 1.0).sqrt();
    let denom = (sp - 2.0) * r + sm;
    if denom.abs() < 1e-12 {
        return None;
    }
    Some(((sp * r - sm) / denom).clamp(-1.0, 1.0))
}

// Sample (n-1) Fano factor of xs, None when the mean is not positive or the
// counts are flat.
fn fano(xs: &[f64]) -> Option<f64> {
    let n = xs.len();
    if n < 2 {
        return None;
    }
    let mean = xs.iter().sum::<f64>() / n as f64;
    if mean <= 1e-12 {
        return None;
    }
    let var = xs.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1) as f64;
    if var <= 1e-12 {
        return None;
    }
    Some(var / mean)
}

// VEITCH-ABRY HURST (WAVELET-VARIANCE / LOGSCALE-DIAGRAM ESTIMATOR)
//
// H IS THE LONG-RANGE-DEPENDENCE EXPONENT. FOR FRACTIONAL GAUSSIAN
// NOISE THE VARIANCE OF THE DETAIL COEFFICIENTS AT OCTAVE j SCALES AS
//   E[d_j^2] ~ 2^(j*(2H - 1)),
// SO A LEAST-SQUARES FIT OF log2(E[d_j^2]) AGAINST j HAS SLOPE 2H - 1
// AND H = (SLOPE + 1) / 2. THIS IS THE VEITCH-ABRY (1999) ESTIMATOR
// WITH A HAAR FILTER, WHICH IS THE CHEAPEST MULTIRESOLUTION ANALYSIS
// AND NEEDS NO FILTER STATE.
//
// READING IT: H = 0.5 IS AN UNCORRELATED SEQUENCE -- THIS WINDOW SAYS
// NOTHING ABOUT THE NEXT. H > 0.5 IS PERSISTENT: WHAT IS HAPPENING
// TENDS TO KEEP HAPPENING, WHICH IS EXACTLY THE "THE SAME TASK IS
// STATISTICALLY LIKELY TO RETURN" PROPERTY THAT MAKES CACHE
// AMORTIZATION PAY. H < 0.5 IS ANTI-PERSISTENT / MEAN-REVERTING, WHERE
// A BUSY WINDOW PREDICTS AN IDLE ONE.
//
// IT READS EACH DOMAIN's LANE DEPTH PER BUCKET AND SETS THAT DOMAIN's RESCUE
// THRESHOLD. ON ARRIVAL COUNTS IT AGREES WITH THE FANO-SLOPE HURST WITHIN 0.06
// (RESEARCH t17).

// MINIMUM SAMPLES: 16 GIVES THREE USABLE OCTAVES (8, 4 AND 2 DETAIL
// COEFFICIENTS), WHICH IS THE FLOOR FOR A SLOPE THAT IS A FIT RATHER
// THAN A LINE THROUGH TWO POINTS.
pub const HURST_MIN_SAMPLES: usize = 16;

// AN OCTAVE CONTRIBUTES TO THE FIT ONLY WITH AT LEAST THIS MANY DETAIL
// COEFFICIENTS. THE COARSEST OCTAVES CARRY THE FEWEST AND THE NOISIEST
// VARIANCE ESTIMATES; INCLUDING A ONE-COEFFICIENT OCTAVE LETS A SINGLE
// SAMPLE SET THE SLOPE.
const HURST_MIN_COEFFS: usize = 2;

pub fn veitch_abry_hurst<const N: usize>(w: &RawWindow<N>) -> Option<f64> {
    let n = w.filled;
    if n < HURST_MIN_SAMPLES {
        return None;
    }

    let mut a: [f64; N] = [0.0; N];
    let mut k = 0;
    for x in w.iter() {
        a[k] = x;
        k += 1;
    }

    // HAAR CASCADE. AT EACH OCTAVE THE APPROXIMATION HALVES IN LENGTH
    // AND THE DETAIL VARIANCE IS ACCUMULATED. THE 1/sqrt(2) KEEPS THE
    // TRANSFORM ORTHONORMAL, SO A WHITE SEQUENCE HOLDS ITS VARIANCE
    // ACROSS OCTAVES AND LANDS ON SLOPE 0 -> H = 0.5.
    const INV_SQRT2: f64 = std::f64::consts::FRAC_1_SQRT_2;
    let mut len = n;
    let mut octave = 0usize;
    // (j, log2(mean d^2)) PAIRS, AT MOST log2(N) OF THEM.
    let mut xs: [f64; 64] = [0.0; 64];
    let mut ys: [f64; 64] = [0.0; 64];
    let mut pts = 0usize;

    while len >= 2 && pts < xs.len() {
        let half = len / 2;
        octave += 1;
        let mut sq = 0.0;
        for i in 0..half {
            let lo = a[2 * i];
            let hi = a[2 * i + 1];
            let d = (lo - hi) * INV_SQRT2;
            sq += d * d;
            a[i] = (lo + hi) * INV_SQRT2;
        }
        if half >= HURST_MIN_COEFFS {
            let mean_sq = sq / half as f64;
            // A PERFECTLY FLAT OCTAVE HAS NO SCALING INFORMATION AND ITS
            // log2 IS -inf; SKIP IT RATHER THAN POISON THE FIT.
            if mean_sq > 1e-300 {
                xs[pts] = octave as f64;
                ys[pts] = mean_sq.log2();
                pts += 1;
            }
        }
        len = half;
    }

    if pts < 3 {
        return None;
    }

    // ORDINARY LEAST SQUARES ON (j, log2 E[d_j^2]).
    let m = pts as f64;
    let mut sx = 0.0;
    let mut sy = 0.0;
    for i in 0..pts {
        sx += xs[i];
        sy += ys[i];
    }
    let mx = sx / m;
    let my = sy / m;
    let mut num = 0.0;
    let mut den = 0.0;
    for i in 0..pts {
        let dx = xs[i] - mx;
        num += dx * (ys[i] - my);
        den += dx * dx;
    }
    if den < 1e-12 {
        return None;
    }
    let slope = num / den;
    let h = (slope + 1.0) / 2.0;
    // H IS DEFINED ON [0, 1]. A SHORT WINDOW CAN PRODUCE A SLOPE OUTSIDE
    // THAT; CLAMP RATHER THAN REPORT AN IMPOSSIBLE EXPONENT.
    Some(h.clamp(0.0, 1.0))
}

// PRICED ESTIMATOR FORMS
//
// Each pairs the existing computation with a confidence, and lowers the hard
// refusal to the point where the ARITHMETIC breaks rather than where the
// STATISTICS get thin. The old floors survive as the confidence ceiling: at the
// old gate the reading is worth its full weight, below it a proportional share.
//
// Hurst stays gated at 16, and that floor is not statistical -- the wavelet
// fit needs three octaves with two coefficients each, and a window of 8 yields
// two usable octaves, which is a line through two points rather than a
// regression. There is no weakly-known answer there; there is no answer. Above
// the gate it is priced like the rest, reaching full weight at 64, where
// sublimation's spectral lens first reports.

// A single pair is enough to define lag-1; eight is where it stops being noise.
const ACF1_MATH_MIN: usize = 3;
pub fn lag1_autocorr_priced<const N: usize>(w: &RawWindow<N>) -> Option<Priced> {
    let n = w.filled;
    if n < ACF1_MATH_MIN {
        return None;
    }
    let v = lag1_autocorr_raw(w)?;
    Some(Priced {
        value: v,
        confidence: confidence(n, ACF1_MATH_MIN, ACF1_MIN_SAMPLES),
    })
}

// Burstiness needs a sample stdev, so n >= 2. The Kim-Jo correction is defined
// from there; four was a comfort floor, not a requirement.
const BURSTINESS_MATH_MIN: usize = 2;

// KIM-JO ON ARRIVALS PER BUCKET. FOR A RENEWAL PROCESS THE FANO FACTOR OF THE
// COUNTS TENDS TO THE SQUARED CV OF THE GAPS, SO r = sqrt(F); n IS THE NUMBER
// OF GAPS, THE ARRIVALS THE WINDOW HOLDS. PRICED ON THE BUCKETS THE WINDOW
// HOLDS.
pub fn kim_jo_counts_priced<const N: usize>(w: &RawWindow<N>) -> Option<Priced> {
    let n = w.filled;
    if n < BURSTINESS_MATH_MIN {
        return None;
    }
    let mut s: [f64; N] = [0.0; N];
    for (k, x) in w.iter().enumerate() {
        s[k] = x;
    }
    let f = fano(&s[..n])?;
    let arrivals: f64 = s[..n].iter().sum();
    if arrivals < 2.0 {
        return None;
    }
    let v = kim_jo_a(arrivals, f.sqrt())?;
    Some(Priced {
        value: v,
        confidence: confidence(n, BURSTINESS_MATH_MIN, BURSTINESS_MIN_SAMPLES),
    })
}

// Hurst: gated at 16, priced to 64. See above.
const HURST_FULL_SAMPLES: usize = 64;
pub fn veitch_abry_hurst_priced<const N: usize>(w: &RawWindow<N>) -> Option<Priced> {
    let n = w.filled;
    veitch_abry_hurst(w).map(|v| Priced {
        value: v,
        confidence: confidence(n, HURST_MIN_SAMPLES - 1, HURST_FULL_SAMPLES),
    })
}
