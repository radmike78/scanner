"""Offline local assessment signature and selection controls."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import verify_briefing


class TestBriefing(unittest.TestCase):
    def test_offline_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            key = p / "key"
            payload = p / "data"
            payload.write_bytes(b'{"schema":"krino.local-briefing/v1","jobs":[{"job":"local"}]}')
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
            pub = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])[-32:]
            sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", payload])
            envelope = {k: base64.b64encode(v).decode() for k,v in
                        (("payload",payload.read_bytes()),("public_key",pub),("signature",sig))}
            pin = hashlib.sha256(pub).hexdigest()
            self.assertEqual(verify_briefing.verify(json.dumps(envelope),pin)["jobs"][0]["job"], "local")
            with self.assertRaises(ValueError):
                verify_briefing.verify(json.dumps(envelope),"0"*64)
            envelope["payload"] = base64.b64encode(payload.read_bytes()+b" ").decode()
            with self.assertRaises(subprocess.CalledProcessError):
                verify_briefing.verify(json.dumps(envelope),pin)

    def test_browser_signature_and_selection(self):
        script = Path(__file__).resolve().parents[1]/"cmd/krino-eval/history.js"
        test = r"""
const assert = require('node:assert/strict');
(async()=>{
  const keys=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  const pub=await crypto.subtle.exportKey('raw',keys.publicKey);
  const pin=Buffer.from(await crypto.subtle.digest('SHA-256',pub)).toString('hex');
  const payload=Buffer.from(JSON.stringify({schema:'krino.local-briefing/v1',jobs:[{job:'id',coverage:'incomplete',reported_instances:null}]}));
  const signature=await crypto.subtle.sign('Ed25519',keys.privateKey,payload);
  const envelope={public_key:Buffer.from(pub).toString('base64'),payload:payload.toString('base64'),signature:Buffer.from(signature).toString('base64')};
  const report=await readBriefing(envelope,pin,['id']);
  assert.equal(briefingRows(report.jobs)[0].instances,null);
  await assert.rejects(readBriefing(envelope,pin,['other']));
  await assert.rejects(readBriefing(envelope,'0'.repeat(64),['id']));
  envelope.payload=Buffer.concat([payload,Buffer.from(' ')]).toString('base64');
  await assert.rejects(readBriefing(envelope,pin,['id']));
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        subprocess.run(["node","-e",script.read_text()+test],check=True,timeout=10)
