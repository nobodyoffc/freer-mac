import XCTest
@testable import FCDomain

/// The getting-started checklist: which steps show, what each waits on,
/// and when the card appears at all.
final class OnboardingTests: XCTestCase {

    private let guide = "FGuideFid1111111111111111111111111"

    /// A funded FID past the CDD activation height with coins old enough
    /// to carve.
    private func funded(cd: Int64 = 5, balance: Int64 = 100_000_000) -> LiveFidInfo {
        var info = LiveFidInfo(fid: "FNewcomer")
        info.balance = balance
        info.cd = cd
        info.guide = guide
        info.bestHeight = 4_100_000
        return info
    }

    private func status(_ facts: OnboardingFacts, _ step: OnboardingStep) -> OnboardingStatus? {
        Onboarding(facts).status(of: step)
    }

    // MARK: - the CDD rule

    func testCddIsRequiredFromTheActivationHeightOn() {
        XCTAssertFalse(FeipCdd.isRequired(atHeight: 3_999_999))
        XCTAssertTrue(FeipCdd.isRequired(atHeight: 4_000_000))
        XCTAssertTrue(FeipCdd.isRequired(atHeight: nil), "an unknown height must not let a carve through for nothing")
    }

    // MARK: - steps

    func testABrandNewFidWaitsOnItsFirstFch() {
        var info = LiveFidInfo(fid: "FNewcomer")
        info.balance = 0
        let facts = OnboardingFacts(prikeyBackedUp: false, chain: info)
        let ob = Onboarding(facts)

        XCTAssertEqual(ob.status(of: .backupPrikey), .open)
        XCTAssertEqual(ob.status(of: .firstFch), .open)
        XCTAssertEqual(ob.status(of: .registerCid), .waiting(.step(.firstFch)))
        XCTAssertEqual(ob.status(of: .setHome), .waiting(.step(.firstFch)))
        XCTAssertEqual(ob.status(of: .addGuide), .waiting(.step(.firstFch)))
        XCTAssertEqual(ob.status(of: .joinSquare), .waiting(.step(.firstFch)))
        XCTAssertEqual(ob.current?.step, .backupPrikey)
        XCTAssertFalse(ob.canCarve)
    }

    func testAMasterOnChainBacksThePrikeyUp() {
        var info = funded()
        info.master = "FMasterFid11111111111111111111111"
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: false, chain: info))

        XCTAssertEqual(ob.status(of: .backupPrikey), .done, "the master holds the key, sealed to it, on the chain")
        XCTAssertEqual(ob.backupMaster, "FMasterFid11111111111111111111111", "the card names who can open that copy")
    }

    func testABlankMasterFieldBacksNothingUp() {
        var info = funded()
        info.master = "   "
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: false, chain: info))

        XCTAssertEqual(ob.status(of: .backupPrikey), .open)
        XCTAssertNil(ob.backupMaster)
    }

    func testAMasterCarveOnItsWayLeavesTheBackupWaitingForTheChain() {
        // Broadcast is not done — the carve can still be dropped — but the step
        // has to say something is in flight rather than sit there unchanged.
        let facts = OnboardingFacts(
            prikeyBackedUp: false, chain: funded(),
            pending: [.backupPrikey: OnboardingPending(txid: "tx1", overdue: false)]
        )
        XCTAssertEqual(status(facts, .backupPrikey), .pending(txid: "tx1"))
        XCTAssertNil(Onboarding(facts).backupMaster)
    }

    func testAMasterCarveOverADayOldStallsTheBackup() {
        let facts = OnboardingFacts(
            prikeyBackedUp: false, chain: funded(),
            pending: [.backupPrikey: OnboardingPending(txid: "tx1", overdue: true)]
        )
        XCTAssertEqual(status(facts, .backupPrikey), .stalled(txid: "tx1"))
    }

    func testACopyOfYourOwnStillSettlesTheBackupWhileTheMasterCarveConfirms() {
        let facts = OnboardingFacts(
            prikeyBackedUp: true, chain: funded(),
            pending: [.backupPrikey: OnboardingPending(txid: "tx1", overdue: false)]
        )
        XCTAssertEqual(status(facts, .backupPrikey), .done)
    }

    func testUnknownChainStateIsNeitherDoneNorOpen() {
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: true, chain: nil))
        XCTAssertEqual(ob.status(of: .firstFch), .unknown)
        XCTAssertEqual(ob.status(of: .registerCid), .unknown)
        XCTAssertNil(ob.current, "nothing to expand until the chain answers")
        XCTAssertFalse(ob.hasRequiredStepOpen, "a slow index must not flash the card for a finished identity")
    }

    func testYoungCoinsWaitWithAForecast() {
        // 0.25 FCH with no coin days yet: four days to one CD.
        let facts = OnboardingFacts(prikeyBackedUp: true, chain: funded(cd: 0, balance: 25_000_000))
        XCTAssertEqual(status(facts, .firstFch), .done)
        XCTAssertEqual(status(facts, .registerCid), .waiting(.coinDays(have: 0, need: 1, days: 4)))
        XCTAssertEqual(status(facts, .addGuide), .open, "adding the guide as a contact costs nothing")
        XCTAssertFalse(Onboarding(facts).canCarve)
    }

    func testBeforeActivationYoungCoinsCanCarve() {
        var info = funded(cd: 0)
        info.bestHeight = 3_900_000
        let facts = OnboardingFacts(prikeyBackedUp: true, chain: info)
        XCTAssertEqual(status(facts, .registerCid), .open)
        XCTAssertTrue(Onboarding(facts).canCarve)
    }

    func testAFidThatSpentEverythingStillCountsAsFunded() {
        var info = funded(cd: 0, balance: 0)
        info.guide = guide
        let facts = OnboardingFacts(prikeyBackedUp: true, chain: info)
        XCTAssertEqual(status(facts, .firstFch), .done)
        XCTAssertEqual(status(facts, .registerCid), .waiting(.coinDays(have: 0, need: 1, days: nil)))
    }

    func testCidAndHomeComeFromTheChain() {
        var info = funded()
        info.cid = "alice_VkUV"
        info.home = [ServiceName.dock: "(sid)abc", ServiceName.disk: ""]
        let facts = OnboardingFacts(prikeyBackedUp: true, chain: info)
        XCTAssertEqual(status(facts, .registerCid), .done)
        XCTAssertEqual(status(facts, .setHome), .open, "a blank DISK is not a DISK")

        // Another client may have written a bare key; that FID is still
        // reachable, so it still counts.
        info.home?[ServiceName.disk] = nil
        info.home?["DISK"] = "https://disk.example"
        XCTAssertEqual(status(OnboardingFacts(prikeyBackedUp: true, chain: info), .setHome), .done)
    }

    func testAddingTheGuideIsDoneByTheContact() {
        var facts = OnboardingFacts(prikeyBackedUp: true, chain: funded())
        XCTAssertEqual(status(facts, .addGuide), .open)
        facts.guideIsContact = true
        XCTAssertEqual(status(facts, .addGuide), .done)
    }

    func testNoGuideOnRecordDropsTheStep() {
        var info = funded()
        info.guide = nil
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: true, chain: info))
        XCTAssertNil(ob.status(of: .addGuide))
        XCTAssertNil(ob.guide)
    }

    func testABroadcastCarveIsPendingNotDone() {
        var facts = OnboardingFacts(
            prikeyBackedUp: true, chain: funded(),
            pending: [.registerCid: OnboardingPending(txid: "tx1", overdue: false),
                      .joinSquare: OnboardingPending(txid: "tx2", overdue: false)]
        )
        let ob = Onboarding(facts)
        XCTAssertEqual(ob.status(of: .registerCid), .pending(txid: "tx1"))
        XCTAssertEqual(ob.status(of: .joinSquare), .pending(txid: "tx2"))
        XCTAssertEqual(ob.current?.step, .setHome, "nothing to do on a pending step but wait")
        XCTAssertFalse(ob.isComplete)
        XCTAssertTrue(ob.hasRequiredStepOpen, "the card must outlive a carve that has not landed")

        facts.joinedSquare = true
        XCTAssertEqual(Onboarding(facts).status(of: .joinSquare), .done, "the chain wins over the record")
    }

    func testAPendingCarveOverADayOldStallsAndReopens() {
        let facts = OnboardingFacts(
            prikeyBackedUp: true, chain: funded(),
            pending: [.setHome: OnboardingPending(txid: "tx3", overdue: true)]
        )
        let ob = Onboarding(facts)
        XCTAssertEqual(ob.status(of: .setHome), .stalled(txid: "tx3"))
    }

    func testSkippedStepsSettle() {
        let facts = OnboardingFacts(
            prikeyBackedUp: true, chain: funded(), skipped: [.addGuide, .joinSquare]
        )
        XCTAssertEqual(status(facts, .addGuide), .skipped)
        XCTAssertEqual(status(facts, .joinSquare), .skipped)
    }

    // MARK: - showing the card

    func testMasterIsNotAStep() {
        // A beginner has no other FID to name; the master is in Settings.
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: true, chain: funded()))
        XCTAssertFalse(ob.items.map(\.step.rawValue).contains("setMaster"))
    }

    func testAnIdentitySetUpBeforeTheChecklistNeverSeesIt() {
        var info = funded()
        info.cid = "alice_VkUV"
        info.home = ["DOCK": "sid1", "DISK": "sid2"]
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: true, chain: info))
        XCTAssertFalse(ob.isComplete, "the optional steps are still open")
        XCTAssertFalse(ob.shouldShow(started: false))
        XCTAssertTrue(ob.shouldShow(started: true))
    }

    func testARequiredStepAlwaysShowsIt() {
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: false, chain: nil))
        XCTAssertTrue(ob.shouldShow(started: false))
    }

    func testCompleteHidesIt() {
        var info = funded()
        info.cid = "alice_VkUV"
        info.home = ["DOCK": "sid1", "DISK": "sid2"]
        let ob = Onboarding(OnboardingFacts(
            prikeyBackedUp: true, chain: info,
            guideIsContact: true, joinedSquare: true
        ))
        XCTAssertTrue(ob.isComplete)
        XCTAssertFalse(ob.shouldShow(started: true))
    }

    func testAFinishedIdentityLooksUnfinishedUntilTheChainAnswers() {
        // Why the completion is persisted: at launch every chain-backed step
        // is unknown, so a started identity would get the card back.
        let ob = Onboarding(OnboardingFacts(
            prikeyBackedUp: true, chain: nil, skipped: [.addGuide, .joinSquare]
        ))
        XCTAssertFalse(ob.isComplete, "unknown is not settled, so this cannot mark it complete")
        XCTAssertTrue(ob.shouldShow(started: true))
    }

    // MARK: - hiding it

    func testHidingKeepsOnlyAnOpenBackup() {
        let ob = Onboarding(OnboardingFacts(prikeyBackedUp: false, chain: funded()))
        XCTAssertEqual(ob.visibleItems(started: true, hidden: false).map(\.step), ob.items.map(\.step))
        XCTAssertEqual(ob.visibleItems(started: true, hidden: true).map(\.step), [.backupPrikey])
    }

    func testHidingKeepsABackupStillWaitingForTheChain() {
        let ob = Onboarding(OnboardingFacts(
            prikeyBackedUp: false, chain: funded(),
            pending: [.backupPrikey: OnboardingPending(txid: "tx1", overdue: false)]
        ))
        XCTAssertEqual(ob.visibleItems(started: true, hidden: true).map(\.step), [.backupPrikey])
    }

    func testHidingABackedUpListLeavesNothing() {
        let own = Onboarding(OnboardingFacts(prikeyBackedUp: true, chain: funded()))
        XCTAssertTrue(own.visibleItems(started: true, hidden: true).isEmpty)
        var info = funded()
        info.master = "FMaster"
        let sealed = Onboarding(OnboardingFacts(prikeyBackedUp: false, chain: info))
        XCTAssertTrue(sealed.visibleItems(started: true, hidden: true).isEmpty, "a master is a backup")
    }

    // MARK: - persistence

    func testHiddenDefaultsToFalseAndCanBeTakenBack() {
        var setting = Setting(mainFid: "FMain")
        XCTAssertFalse(setting.onboardingHidden)
        setting.onboardingHidden = true
        XCTAssertEqual(setting.settingMap[Setting.onboardingHiddenKey], .bool(true))
        XCTAssertTrue(setting.onboardingHidden)
        setting.onboardingHidden = false
        XCTAssertFalse(setting.onboardingHidden)
    }

    func testSkippedRoundTripsThroughTheSettingAndDropsUnknownNames() {
        var setting = Setting(mainFid: "FMain")
        XCTAssertEqual(setting.onboardingSkipped, [])
        setting.onboardingSkipped = [.joinSquare, .addGuide]
        XCTAssertEqual(setting.settingMap[Setting.onboardingSkippedKey], .string("addGuide,joinSquare"))
        XCTAssertEqual(setting.onboardingSkipped, [.joinSquare, .addGuide])

        setting.settingMap[Setting.onboardingSkippedKey] = .string("joinSquare,somethingNew")
        XCTAssertEqual(setting.onboardingSkipped, [.joinSquare])
    }

    func testCompletedDefaultsToFalseAndRoundTrips() {
        var setting = Setting(mainFid: "FMain")
        XCTAssertFalse(setting.onboardingCompleted)
        setting.onboardingCompleted = true
        XCTAssertEqual(setting.settingMap[Setting.onboardingCompletedKey], .bool(true))
        XCTAssertTrue(setting.onboardingCompleted)
    }
}
