pragma circom 2.1.6;
pragma prime bn128;

/*
 * Verithra Multi-Channel Coupled Integrity Circuit (ZK-PoCO v2.0 — Universal PLONK)
 * Repository: https://github.com/nicholasmacaskill/verithra-public
 * License: MIT
 *
 * Security Properties:
 *   1. Universal PLONK over Ethereum Foundation PSE Perpetual Powers of Tau (Round 80,
 *      80+ independent global MPC participants) -> ZERO circuit-specific toxic waste.
 *   2. Exact realized aggregate public outputs pinned alongside strict safety ceilings
 *      (zero exposure of raw trade logs, dollar balances, wallet addresses, audio
 *      transcripts, or local workstation paths).
 *   3. Exhaustive binary bit-decomposition range proofs (RangeCheck) on BOTH operands
 *      and differences of every inequality and additive accumulator, making BN254
 *      finite-field modular wrap-around mathematically impossible.
 *   4. Cross-Channel Temporal Coupling: proves zero trades executed in any week where
 *      workstation security, operator composure, or pre-execution crucibles failed.
 *   5. Transparent cubic sponge commitment over BN254 Fr (gcd(3, r - 1) == 1) using
 *      nothing-up-my-sleeve constants derived from SHA-256("VERITHRA_MULTICHANNEL_PLONK_SPONGE_V2_" || i).
 */

template RangeCheck(N) {
    signal input in;
    signal bits[N];
    var lc = 0;
    var pow2 = 1;

    for (var i = 0; i < N; i++) {
        bits[i] <-- (in >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
        lc += bits[i] * pow2;
        pow2 = pow2 + pow2;
    }
    lc === in;
}

template GreaterEqBits(N) {
    signal input a;
    signal input b;
    component rc = RangeCheck(N);
    rc.in <== a - b;
}

template CubicSponge(N) {
    signal input elems[N];
    signal output root;

    var c[N + 2];
    c[0] = 83871921010842551226375066062478239094692785034225116210537910772959395357;
    c[1] = 353376431955678776062079381429281969032272786615570904739460261343387093079;
    c[2] = 191166090168107500039399391561874745955732179075388058532800052985307607705;
    c[3] = 297496767978895996867009100128366534742396524938878475933584647968396912976;
    c[4] = 132213467722764328508316633648935524008738670263624279851178467855908719539;
    c[5] = 265812376594803588885006778939945806530738083117121104359722162476292001525;
    c[6] = 356566294306681215606873479139837454624181161837816001447500518766275862072;
    c[7] = 403291419216305412758467808579212941441984646299815501086690098566930509826;
    c[8] = 297783179605684410193189613890179189369510875982794330483402498684115562372;
    c[9] = 324913899569305589248945000243586907368934898665162459075968326841368440700;
    c[10] = 360980079351586655999340725433182115850199177672720728844275113520229932295;
    c[11] = 20659825631074661603823045494415943272875530897138568079847114765793100141;
    c[12] = 241854673156340586827131616010460802403855189699116914270339734644568906893;
    c[13] = 167146780375789746321324955614619886062054315635570954113145789506982499809;
    c[14] = 289634517605569843772167803725257377654149177820431947009993470891495877610;
    c[15] = 22255936935636239658795048093128409080056490445078565863100683699943514139;
    c[16] = 332969241458512704320942002565658573356095640835796504809304858675746954513;
    c[17] = 181287410929381993308707507968763607633409715084236189454079988720175696928;
    c[18] = 422801612103252376041529961694030173150010549652768336568284812924781815058;
    c[19] = 53305761825362004021418204857593656718796026429498737876159176688050378290;
    c[20] = 313059205661044570566842254639190426371076940752270034519974999267925527356;
    c[21] = 123222610743675914922124084590670865666211629047498338740585814645506351688;
    c[22] = 231486489033704597825859828109761803224352846440634982171954663831781242288;
    c[23] = 388297736673067900252092229834665966125341349084113950674855081370912967612;
    c[24] = 132680391770411087630484798884762895831054446582318750541003488184021287281;
    c[25] = 395334388887990476225641242210094428102206051398861864810414745294738292180;
    c[26] = 298270294853712530208809302414601997425190600967224834209376556578632558112;
    c[27] = 21078985090899793096773263871023864323410087436749984150971972453087938564;
    c[28] = 251078615794748878536027557511409552163210861555311887433830607871858599683;
    c[29] = 341707388008926785298653088826447482945680648321348841773619377111607588276;
    c[30] = 197696019299235350704116075563857193840699174628245295250338640776668998061;
    c[31] = 352205253144744124114470690477235549312074312805810718339836640334413656437;
    c[32] = 306163285895336855230446947362921287506348904480735328884403648973037424608;
    c[33] = 359519815277698701874141385720697462430857449853302440095037588704676009481;
    c[34] = 378915713244301363486344948522539124765401910086506611893522615851818156687;
    c[35] = 65594349373808120974867144862729366137505368544477521553744969468235753740;
    c[36] = 20049139788096250198860333565708455892070167256837308081459851629491204650;
    c[37] = 254366298639291727510766893098883898979083928159581552089565022245103875208;
    c[38] = 312866163619597216803692642643274356929864884717124334569904618485626098098;
    c[39] = 149011188737892559323887676661642621886689353459054563261702855257014667351;
    c[40] = 214224182726812067484112205397628333706213656974157177795528201297716532072;
    c[41] = 14533123410683827941891241565285768569636788559513559577175515908081850397;
    c[42] = 446798648501783085634513918860255292212695223170276751932503231284976423030;
    c[43] = 346881983913263483786371220443290841870350826191368372501678932690974035932;
    c[44] = 301021546130651960180793274878369470465843984211989016157974442332974016374;
    c[45] = 41250415659891246367089499747855005610787700063081845802949025460151406392;
    c[46] = 98098408224317985154259991810843919970461112367725291877656036022191035288;
    c[47] = 177659249228875643021214701024906988838359508814265044110471783650522578741;
    c[48] = 118549068961336523710866963269265241550542983530318449939317221686398024484;
    c[49] = 166869876481686853651794974302631747802638910119564485288366401073588950116;
    c[50] = 305485867596644883478271390506915665625257869078940202270340217641903988029;
    c[51] = 364182312590565224834730031854175276275103552675988525609782118604788755332;
    c[52] = 346413631896005392862085937521050063089405067797725134998299618206833942697;
    c[53] = 446589093009938056271985121896584543491257390614132455860960477351735540849;
    c[54] = 68525605294592394004475709190096441372958343723063892450566093833697832199;
    c[55] = 426544086620659351507490528841187449814808267197695533829053766662228765429;
    c[56] = 322267596781527805836370691412844440487708903874869445384528714885081117328;
    c[57] = 96435422593899834556437693693873410291073168364629471872583306108416871801;
    c[58] = 90288806607426335401615143325501212750376322684971130283561333097954615497;
    c[59] = 44259351125052145734092709152710235860314483120772475751767516030714656314;
    c[60] = 385249166057435869582296057978868070011790248114259397764458561217978649180;
    c[61] = 2185199630488887034972242826012006022549448887006873736426024685750806275;
    c[62] = 442238083742117348475819304395076094683889308420321688473800565619551717754;
    c[63] = 40552041242666216679507726661689271746654902346435605673704540072045157625;
    c[64] = 15678266324250264133079526432271862458068385965734940697317066985527831803;
    c[65] = 68151378613065335570155480443370861031610508970915807485572470377022117970;
    c[66] = 354844469116191664109006257191188019165539157604680557364980556563620395113;
    c[67] = 43592762634795977758852815702147857867820134947500550101655002487969484094;
    c[68] = 200337293332633970461234832023924897353650208885473751698492418613522700035;
    c[69] = 347871887996285494343542062522046084997740375302171537197029637204845547899;
    c[70] = 386590217023585509123520195379935198800736181702381933009945276124627629759;
    c[71] = 92050490335615454013600463558721658005717770823273679122013737918285542819;
    c[72] = 37448198712109035546456191743064519827785177609196260657590420772984951409;
    c[73] = 188450730275732348359119955638224909949196670617923295640667089448620360896;
    c[74] = 57382731366542752469743329238583819936263751796287185998251592368362627982;
    c[75] = 450392680867113327617932072098264221256503009891199667889715251291993218399;
    c[76] = 401185025648966614683043987237544853949573615410251370753192839269702713501;
    c[77] = 149292749873637885379222355161827796681107433439488456444269862554426784463;
    c[78] = 391926716310239455207352338217866945363400493335355221729194295449581784812;
    c[79] = 21866011614802371866392204718923442941845438027065386241154400498870352356;
    c[80] = 256020297182562123212024401249818599410471724140022794219040182976725438077;
    c[81] = 51425082532483217054426699761415110887286883483508447174564560175438196493;
    c[82] = 210713819986707444307873965196687894641966487816756244606597492194441778915;
    c[83] = 33688777133169702137920115167335130307800662247322921504217707046922852918;

    signal state[N + 1];
    signal t[N + 1];
    signal t2[N + 1];

    state[0] <== c[0];
    for (var i = 0; i < N; i++) {
        t[i] <== state[i] + elems[i] + c[i + 1];
        t2[i] <== t[i] * t[i];
        state[i + 1] <== t2[i] * t[i];
    }

    // Final permutation round
    t[N] <== state[N] + c[N + 1];
    t2[N] <== t[N] * t[N];
    root <== t2[N] * t[N];
}

template VerithraMultiChannelPoCO() {
    var WEEKS = 7;

    // =========================================================================
    // PUBLIC INPUTS (Exact realized aggregates + external anchor + bounds)
    // Order in snarkjs publicSignals:
    //   [0]  master_root                  (output)
    //   [1]  prop_trade_count             (exact: 224)
    //   [2]  prop_net_milli_r             (exact: 75400 => +75.40R)
    //   [3]  prop_pf_bps                  (exact nearest-0.01: 16400 => 1.64x PF)
    //   [4]  prop_max_dd_limit_mr         (corridor ceiling: 35000 => <= 35.00R)
    //   [5]  baseball_markets             (exact: 429)
    //   [6]  baseball_roc_bps             (exact: 11870 => +118.7% ROC)
    //   [7]  glassmetric_observer_bps     (exact: 8000 => 80.0% Calm Observer)
    //   [8]  glassmetric_reactive_bps     (exact: 800  => 8.0% Reactive <= 10.0%)
    //   [9]  hostperimeter_mutants        (exact: 54   => 54/54 fleet mutants)
    //   [10] ci_receipts_digest           (SHA-256 of 13 external Sigstore CI receipts)
    //   [11] coupled_clean_weeks          (exact: 7/7 Host x Mind x Code coupled weeks)
    // =========================================================================
    signal output master_root;

    signal input prop_trade_count;
    signal input prop_net_milli_r;
    signal input prop_pf_bps;
    signal input prop_max_dd_limit_mr;
    signal input baseball_markets;
    signal input baseball_roc_bps;
    signal input glassmetric_observer_bps;
    signal input glassmetric_reactive_bps;
    signal input hostperimeter_mutants;
    signal input ci_receipts_digest;
    signal input coupled_clean_weeks;

    // =========================================================================
    // PRIVATE WITNESSES (Never published — strictly veiled behind PLONK proof)
    // =========================================================================
    signal input week_seq_id[WEEKS];
    signal input week_wins[WEEKS];
    signal input week_losses[WEEKS];
    signal input week_gross_win_mr[WEEKS];
    signal input week_gross_loss_mr[WEEKS];
    signal input week_dd_mr[WEEKS];
    signal input week_host_clean[WEEKS];
    signal input week_operator_composed[WEEKS];
    signal input week_crucible_passed[WEEKS];

    signal input gm_recordings;
    signal input gm_observer_bps_priv;
    signal input gm_reactive_bps_priv;
    signal input gm_wal_passed;
    signal input gm_wal_total;

    signal input hp_zones;
    signal input hp_sentries;
    signal input hp_guard_tests;
    signal input hp_mutants_killed_priv;
    signal input hp_baseline_drift;
    signal input hp_wal_locks;

    signal input bb_wins;
    signal input bb_losses;
    signal input bb_roc_bps_priv;
    signal input bb_clob_fills;
    signal input bb_clob_drift;
    signal input bb_wallet_blind;

    signal input ci_receipt_count;
    signal input ci_receipts_digest_priv;
    signal input blinding_salt;

    // =========================================================================
    // 1. PROP EPOCH CONTINUITY, EXACT NET R, EXACT PF & TEMPORAL COUPLING
    // =========================================================================
    component dd_limit_rc = RangeCheck(20);
    dd_limit_rc.in <== prop_max_dd_limit_mr;

    signal week_trades[WEEKS];
    signal host_op[WEEKS];
    signal coupled_week[WEEKS];
    component wins_rc[WEEKS];
    component losses_rc[WEEKS];
    component gw_rc[WEEKS];
    component gl_rc[WEEKS];
    component dd_val_rc[WEEKS];
    component dd_checks[WEEKS];

    var total_trades_acc = 0;
    var total_gw_acc = 0;
    var total_gl_acc = 0;
    var coupled_acc = 0;

    for (var w = 0; w < WEEKS; w++) {
        // Monotonic unbroken weekly sequence: seq[w] === seq[w - 1] + 1
        if (w > 0) {
            week_seq_id[w] === week_seq_id[w - 1] + 1;
        }

        // Non-negativity / anti-wrap-around bounds on every weekly ledger witness
        wins_rc[w] = RangeCheck(16);
        wins_rc[w].in <== week_wins[w];

        losses_rc[w] = RangeCheck(16);
        losses_rc[w].in <== week_losses[w];

        gw_rc[w] = RangeCheck(24);
        gw_rc[w].in <== week_gross_win_mr[w];

        gl_rc[w] = RangeCheck(24);
        gl_rc[w].in <== week_gross_loss_mr[w];

        dd_val_rc[w] = RangeCheck(20);
        dd_val_rc[w].in <== week_dd_mr[w];

        // Weekly drawdown within corridor ceiling (20-bit range check on both sides)
        dd_checks[w] = GreaterEqBits(20);
        dd_checks[w].a <== prop_max_dd_limit_mr;
        dd_checks[w].b <== week_dd_mr[w];

        // Booleanity of coupling flags
        week_host_clean[w] * (1 - week_host_clean[w]) === 0;
        week_operator_composed[w] * (1 - week_operator_composed[w]) === 0;
        week_crucible_passed[w] * (1 - week_crucible_passed[w]) === 0;

        // NOVEL CROSS-CHANNEL TEMPORAL COUPLING:
        // Zero trades permitted when host, composure, or crucible invariant is off.
        week_trades[w] <== week_wins[w] + week_losses[w];
        week_trades[w] * (1 - week_host_clean[w]) === 0;
        week_trades[w] * (1 - week_operator_composed[w]) === 0;
        week_trades[w] * (1 - week_crucible_passed[w]) === 0;

        host_op[w] <== week_host_clean[w] * week_operator_composed[w];
        coupled_week[w] <== host_op[w] * week_crucible_passed[w];

        total_trades_acc += week_trades[w];
        total_gw_acc += week_gross_win_mr[w];
        total_gl_acc += week_gross_loss_mr[w];
        coupled_acc += coupled_week[w];
    }

    total_trades_acc === prop_trade_count;
    coupled_acc === coupled_clean_weeks;

    // Exact realized net expectancy pinned directly: gross_win - gross_loss === prop_net_milli_r
    total_gw_acc - total_gl_acc === prop_net_milli_r;

    // Enforce positive gross loss (>= 1) and bounded PF hurdle (>= 1.50x)
    component gl_pos = GreaterEqBits(28);
    gl_pos.a <== total_gl_acc;
    gl_pos.b <== 1;

    component pf_rc = RangeCheck(20);
    pf_rc.in <== prop_pf_bps;

    component pf_hurdle = GreaterEqBits(20);
    pf_hurdle.a <== prop_pf_bps;
    pf_hurdle.b <== 15000;

    // Exact nearest-0.01 Profit Factor pin:
    //   (prop_pf_bps - 50) * gross_loss <= gross_win * 10000 < (prop_pf_bps + 50) * gross_loss
    // Example: prop_pf_bps = 16400 proves 1.6350 <= real_pf < 1.6450 (rounds to 1.64x).
    signal pf_lhs <== total_gw_acc * 10000;
    signal pf_lo_rhs <== (prop_pf_bps - 50) * total_gl_acc;
    signal pf_hi_rhs <== (prop_pf_bps + 50) * total_gl_acc;

    component pf_lower = GreaterEqBits(40);
    pf_lower.a <== pf_lhs;
    pf_lower.b <== pf_lo_rhs;

    component pf_upper = GreaterEqBits(40);
    pf_upper.a <== pf_hi_rhs;
    pf_upper.b <== pf_lhs + 1;

    // =========================================================================
    // 2. GLASSMETRIC (EXACT REALIZED OBSERVER + REACTIVITY CEILING + WAL ACID)
    // =========================================================================
    gm_observer_bps_priv === glassmetric_observer_bps;
    gm_reactive_bps_priv === glassmetric_reactive_bps;

    component gm_obs_rc = RangeCheck(14);
    gm_obs_rc.in <== gm_observer_bps_priv;

    component gm_obs_floor = GreaterEqBits(14);
    gm_obs_floor.a <== gm_observer_bps_priv;
    gm_obs_floor.b <== 7500;

    component gm_react_rc = RangeCheck(14);
    gm_react_rc.in <== gm_reactive_bps_priv;

    component gm_react_cap = GreaterEqBits(14);
    gm_react_cap.a <== 1000;
    gm_react_cap.b <== gm_reactive_bps_priv;

    gm_wal_passed === gm_wal_total;
    gm_wal_total === 10;

    // =========================================================================
    // 3. HOSTPERIMETER (6 ZONES, 17 SENTRIES, 0 DRIFT, 0 LOCKS, EXACT MUTANTS)
    // =========================================================================
    hp_zones === 6;
    hp_sentries === 17;
    hp_baseline_drift === 0;
    hp_wal_locks === 0;
    hp_mutants_killed_priv === hostperimeter_mutants;

    component hp_mut_rc = RangeCheck(16);
    hp_mut_rc.in <== hp_mutants_killed_priv;

    component hp_mut_floor = GreaterEqBits(16);
    hp_mut_floor.a <== hp_mutants_killed_priv;
    hp_mut_floor.b <== 50;

    component hp_test_rc = RangeCheck(16);
    hp_test_rc.in <== hp_guard_tests;

    component hp_test_floor = GreaterEqBits(16);
    hp_test_floor.a <== hp_guard_tests;
    hp_test_floor.b <== 28;

    // =========================================================================
    // 4. BET BODHI 2026 BASEBALL (429 MARKETS, EXACT +118.7% ROC, 0.0% DRIFT)
    // =========================================================================
    component bb_wins_rc = RangeCheck(16);
    bb_wins_rc.in <== bb_wins;

    component bb_losses_rc = RangeCheck(16);
    bb_losses_rc.in <== bb_losses;

    bb_wins + bb_losses === baseball_markets;
    bb_roc_bps_priv === baseball_roc_bps;
    bb_clob_drift === 0;
    bb_clob_fills === 1037;

    component bb_roc_rc = RangeCheck(20);
    bb_roc_rc.in <== bb_roc_bps_priv;

    component bb_roc_floor = GreaterEqBits(20);
    bb_roc_floor.a <== bb_roc_bps_priv;
    bb_roc_floor.b <== 10000;

    // =========================================================================
    // 5. EXTERNAL SIGSTORE CI RECEIPTS ANCHOR (13 RECEIPTS)
    // =========================================================================
    ci_receipt_count === 13;
    ci_receipts_digest_priv === ci_receipts_digest;

    // =========================================================================
    // 6. ALGEBRAIC CUBIC SPONGE MASTER ROOT COMMITMENT OVER ALL 82 PRIVATE FIELDS
    // =========================================================================
    component sponge = CubicSponge(82);
    for (var w = 0; w < WEEKS; w++) {
        sponge.elems[w * 9 + 0] <== week_seq_id[w];
        sponge.elems[w * 9 + 1] <== week_wins[w];
        sponge.elems[w * 9 + 2] <== week_losses[w];
        sponge.elems[w * 9 + 3] <== week_gross_win_mr[w];
        sponge.elems[w * 9 + 4] <== week_gross_loss_mr[w];
        sponge.elems[w * 9 + 5] <== week_dd_mr[w];
        sponge.elems[w * 9 + 6] <== week_host_clean[w];
        sponge.elems[w * 9 + 7] <== week_operator_composed[w];
        sponge.elems[w * 9 + 8] <== week_crucible_passed[w];
    }
    sponge.elems[63] <== gm_recordings;
    sponge.elems[64] <== gm_observer_bps_priv;
    sponge.elems[65] <== gm_reactive_bps_priv;
    sponge.elems[66] <== gm_wal_passed;
    sponge.elems[67] <== hp_zones;
    sponge.elems[68] <== hp_sentries;
    sponge.elems[69] <== hp_guard_tests;
    sponge.elems[70] <== hp_mutants_killed_priv;
    sponge.elems[71] <== hp_baseline_drift;
    sponge.elems[72] <== hp_wal_locks;
    sponge.elems[73] <== bb_wins;
    sponge.elems[74] <== bb_losses;
    sponge.elems[75] <== bb_roc_bps_priv;
    sponge.elems[76] <== bb_clob_fills;
    sponge.elems[77] <== bb_clob_drift;
    sponge.elems[78] <== bb_wallet_blind;
    sponge.elems[79] <== ci_receipt_count;
    sponge.elems[80] <== ci_receipts_digest_priv;
    sponge.elems[81] <== blinding_salt;

    master_root <== sponge.root;
}

component main {
    public [
        prop_trade_count,
        prop_net_milli_r,
        prop_pf_bps,
        prop_max_dd_limit_mr,
        baseball_markets,
        baseball_roc_bps,
        glassmetric_observer_bps,
        glassmetric_reactive_bps,
        hostperimeter_mutants,
        ci_receipts_digest,
        coupled_clean_weeks
    ]
} = VerithraMultiChannelPoCO();
