"""One-at-a-time mutations of the security checks. See mutation-check.sh."""
import subprocess
import sys
from pathlib import Path

CORE = "crates/sss-core/src"
NATIVE = "crates/sss-native/src"
ADAPTER = "adapters/holochain/src"
DEV_KEY = "insecure-dev-keyfile"

MUTATIONS = [
    ("threshold not enforced", f"{CORE}/lib.rs",
     "if accepted.len() < usize::from(plan.threshold()) {", "if false {"),
    ("duplicates counted", f"{CORE}/lib.rs",
     "if !seen.insert(share.share_index()) {", "if false && !seen.insert(share.share_index()) {"),
    ("commitment not checked before interpolation", f"{CORE}/lib.rs",
     "        plan.verify_share(share)?;\n", "        let _ = share;\n"),
    ("key verifier skipped", f"{CORE}/lib.rs",
     "    plan.verify_key(&secret)?;\n", ""),
    ("all-zero secret accepted", f"{CORE}/lib.rs",
     "|| secret.iter().all(|byte| *byte == 0)", ""),
    ("plan id not checked", f"{CORE}/plan.rs",
     "if share.plan_id() != self.plan_id() {", "if false {"),
    ("epoch not checked", f"{CORE}/plan.rs",
     "if share.epoch() != self.epoch() {", "if false {"),
    ("commitment compare always true", f"{CORE}/plan.rs",
     "if bool::from(share.commitment().ct_eq(expected)) {", "if true {"),
    ("verifier constant not compared", f"{CORE}/plan.rs",
     "if bool::from(opened.as_slice().ct_eq(VERIFIER_PLAINTEXT.as_slice())) {", "if true {"),
    ("trailing share bytes accepted", f"{CORE}/share.rs",
     "        reader.finish()?;\n        Ok(Self {\n            version,",
     "        Ok(Self {\n            version,"),
    ("recipient key not compared", f"{NATIVE}/channel.rs",
     "if packet.recipient_key != self.public_key() {", "if false {"),
    ("packet sender key not compared", f"{NATIVE}/channel.rs",
     "if packet.sender_key != *trusted_sender_key {", "if false {"),
    ("weak keys accepted", f"{NATIVE}/channel.rs",
     "if *key == [0; 32] || (point * Scalar::from(8u8)).0 == [0; 32] {", "if false && point.0 == *key {"),
    ("row binding removed", f"{NATIVE}/store.rs",
     "    aad.extend_from_slice(plan_id);\n    aad.extend_from_slice(&epoch.to_be_bytes());\n    aad.extend_from_slice(guardian.as_bytes());",
     "    let _ = (plan_id, epoch, guardian);"),
    ("wrong master key not detected", f"{NATIVE}/store.rs",
     "        store.check_canary()?;\n", "        let _ = store.check_canary();\n"),
    ("stale epoch accepted", f"{NATIVE}/store.rs",
     "if share.epoch() < floor {", "if false && share.epoch() < floor {"),
    ("old shares kept on replacement", f"{NATIVE}/store.rs",
     '"DELETE FROM shares WHERE plan_id = ?1 AND epoch < ?2"', '"DELETE FROM shares WHERE plan_id = ?1 AND epoch < ?2 AND 0"'),
    ("conflicting share overwrites", f"{NATIVE}/store.rs",
     "                Err(Error::ShareConflict)\n", "                Ok(PutShare::AlreadyStored)\n"),
    ("replay conflict ignored", f"{NATIVE}/store.rs",
     "            Some(_) => Err(Error::ReplayConflict),\n", "            Some(_) => Ok(MessageSlot::Duplicate),\n"),
    ("replay not detected", f"{NATIVE}/engine.rs",
     "if tx.record_message(&context, &digest)? == MessageSlot::Duplicate {", "if false && tx.record_message(&context, &digest)? == MessageSlot::Duplicate {"),
    ("binding author not compared", f"{NATIVE}/engine.rs",
     "if binding.author != sender {", "if false {"),
    ("context sender not compared", f"{NATIVE}/engine.rs",
     "if context.sender != sender {", "if false {"),
    ("context recipient not compared", f"{NATIVE}/engine.rs",
     "if context.recipient != self.agent {", "if false {"),
    ("kind and channel not compared", f"{NATIVE}/engine.rs",
     "if session_kind == via_static_key {", "if false {"),
    ("pinned key not compared", f"{NATIVE}/engine.rs",
     "if guardian.encryption_key != packet.sender_key {", "if false {"),
    ("enrolment policy ignored", f"{NATIVE}/engine.rs",
     "if state.accepted.len() < required {", "if false {"),
    ("distribution not limited to acceptors", f"{NATIVE}/engine.rs",
     "if !state.accepted.contains(&guardian.agent) {", "if false {"),
    ("distribution repeatable", f"{NATIVE}/engine.rs",
     'return Err(Error::WrongState("shares were already distributed"));', "let _ = 0;"),
    ("delivery without acceptance", f"{NATIVE}/engine.rs",
     "if state.status != GuardianStatus::Accepted {", "if false {"),
    ("share index not tied to roster", f"{NATIVE}/engine.rs",
     "if share.share_index() != own_entry.share_index {", "if false {"),
    ("delivery not verified against plan", f"{NATIVE}/engine.rs",
     "    sealed_plan.verify_share(&share)?;\n", ""),
    ("requester not authorized", f"{NATIVE}/engine.rs",
     "if !manifest.requesters.contains(&context.sender) {", "if false {"),
    ("request plan digest not compared", f"{NATIVE}/engine.rs",
     "if Some(body.plan_digest) != state.plan_digest {", "if false {"),
    ("requester binding not compared", f"{NATIVE}/engine.rs",
     "if body.requester_binding != binding.action {", "if false {"),
    ("request expiry ignored at intake", f"{NATIVE}/engine.rs",
     "        || body.expires_at_ms <= now_ms\n        || body.issued_at_ms", "        || body.issued_at_ms"),
    ("approval expiry ignored", f"{NATIVE}/engine.rs",
     "            if body.expires_at_ms <= now_ms {\n                return Err(Error::RequestExpired);\n            }\n            let share", "            let share"),
    ("double approval allowed", f"{NATIVE}/engine.rs",
     "            if request.status != RequestStatus::Pending {\n                return Err(Error::AlreadyAnswered);\n            }\n            let body = RecoveryRequestBody::from_bytes(&request.body)?;\n            if body.expires",
     "            let body = RecoveryRequestBody::from_bytes(&request.body)?;\n            if body.expires"),
    ("session request id not compared", f"{NATIVE}/engine.rs",
     "if context.request_id != session.request_id {", "if false {"),
    ("session plan not compared", f"{NATIVE}/engine.rs",
     "if context.plan_id != *session.plan.plan_id() {", "if false {"),
    ("session epoch not compared", f"{NATIVE}/engine.rs",
     "if context.epoch != session.plan.epoch() {", "if false {"),
    ("response index not tied to roster", f"{NATIVE}/engine.rs",
     "if share.share_index() != guardian.share_index {", "if false {"),
    ("response not verified", f"{NATIVE}/engine.rs",
     "        session.plan.verify_share(&share)?;\n", ""),
    ("non-requester may start recovery", f"{NATIVE}/engine.rs",
     "if !manifest.requesters.contains(agent) {", "if false {"),
    ("plan not tied to manifest", f"{NATIVE}/engine.rs",
     "        || plan.context() != &manifest.digest()\n", ""),
    ("store not tied to an agent", f"{NATIVE}/engine.rs",
     "Some(owner) if owner.as_slice() != agent.as_bytes() => {", "Some(owner) if false && owner.is_empty() => {"),
    ("full outbox rejects the message", f"{NATIVE}/error.rs",
     "| Self::OutboxFull => Disposition::Stop,",
     "=> Disposition::Stop,\n            Self::OutboxFull => Disposition::Reject,"),
    ("local failure ends the message", f"{NATIVE}/engine.rs",
     "Disposition::Stop => return Ok(InboxOutcome::Stopped(error)),", "Disposition::Stop => false,"),
    ("cursor passes a held message", f"{NATIVE}/engine.rs",
     ".map_or(highest, |first| first.saturating_sub(1))", ".map_or(highest, |_| highest)"),
    ("settled message handled again", f"{NATIVE}/engine.rs",
     "sequence <= self.cursor || self.settled.contains(&sequence)", "sequence <= self.cursor"),
    ("message behind a held one rejected", f"{NATIVE}/engine.rs",
     "Disposition::Reorder => pass.held.range(..sequence).next().is_some(),", "Disposition::Reorder => false,"),
    ("held message given up on attempts alone", f"{NATIVE}/engine.rs",
     "&& now_ms.saturating_sub(held.first_held_ms) >= MAX_HOLD_MS", "&& now_ms >= held.first_held_ms"),
    ("held message given up on time alone", f"{NATIVE}/engine.rs",
     "if held.attempts >= MAX_HOLD_ATTEMPTS\n            && ", "if "),
    ("unsent counts failed attempts", f"{ADAPTER}/lib.rs",
     "report.unsent = self.engine.pending_outbound(now_ms())?.len();",
     "report.unsent = report.deliveries.iter().filter(|attempt| attempt.error.is_some()).count();"),
    ("dev key permissions not checked", f"{NATIVE}/keys.rs",
     "if metadata.permissions().mode() & 0o077 != 0 {", "if false {"),
    ("dev key symlink followed", f"{NATIVE}/keys.rs",
     "if !metadata.is_file() {", "if false {"),
    ("dev key length not checked", f"{NATIVE}/keys.rs",
     "if metadata.len() != 32 {", "if false {"),
    ("dev key created world readable", f"{NATIVE}/keys.rs",
     ".mode(0o600)", ".mode(0o644)"),
    ("all-zero master key accepted", f"{NATIVE}/keys.rs",
     "if key == [0; 32] {", "if false {"),
]


def run_tests() -> tuple[bool, bool]:
    """Returns (built, all passed)."""
    result = subprocess.run(
        ["cargo", "test", "-p", "sss-core", "-p", "sss-native", "-p", "sss-holochain",
         "--features", f"sss-native/{DEV_KEY}", "--quiet"],
        capture_output=True, text=True, timeout=300,
    )
    built = "could not compile" not in result.stderr
    return built, result.returncode == 0


def main() -> int:
    # Every mutant counts as killed when a test fails, so a tree that already
    # fails would score perfectly.
    built, passed = run_tests()
    if not (built and passed):
        print("BASELINE FAILED: the unmutated tree does not pass")
        return 1
    print("baseline passes")
    sys.stdout.flush()

    survivors, unbuilt = [], []
    for name, path, old, new in MUTATIONS:
        file = Path(path)
        original = file.read_text()
        if original.count(old) < 1:
            print(f"NOT APPLICABLE  {name}")
            unbuilt.append(name)
            continue
        file.write_text(original.replace(old, new, 1))
        try:
            built, passed = run_tests()
        finally:
            file.write_text(original)
        if not built:
            print(f"DID NOT BUILD   {name}")
            unbuilt.append(name)
        elif passed:
            print(f"SURVIVED        {name}")
            survivors.append(name)
        else:
            print(f"killed          {name}")
        sys.stdout.flush()
    print(f"\n{len(MUTATIONS)} mutations, {len(survivors)} survived, {len(unbuilt)} not run")
    return 1 if survivors or unbuilt else 0


if __name__ == "__main__":
    sys.exit(main())
