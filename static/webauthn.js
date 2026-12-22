// CloudShield — real fingerprint via WebAuthn (browser side)
// Include in fingerprint.html and setup_fingerprint.html:
//   <script src="{{ url_for('static', filename='webauthn.js') }}"></script>
//
// Enrol button:   const r = await enrollFingerprint();  location.href = r.redirect;
// Login button:   const r = await verifyFingerprint();  location.href = r.redirect;

const b64uToBuf = s => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer;
};
const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function wa_post(url, body) {
  const r = await fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body || {})
  });
  const d = await r.json();
  if (!r.ok) { const e = new Error(d.error || 'Request failed'); e.data = d; throw e; }
  return d;
}

async function enrollFingerprint() {
  if (!window.PublicKeyCredential) throw new Error('This browser does not support WebAuthn.');
  const opts = await wa_post('/webauthn/register/options');
  opts.challenge = b64uToBuf(opts.challenge);
  opts.user.id = b64uToBuf(opts.user.id);
  (opts.excludeCredentials || []).forEach(c => c.id = b64uToBuf(c.id));
  const cred = await navigator.credentials.create({publicKey: opts});
  return wa_post('/webauthn/register/verify', {
    id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
    response: {
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      attestationObject: bufToB64u(cred.response.attestationObject),
      transports: cred.response.getTransports ? cred.response.getTransports() : []
    },
    clientExtensionResults: cred.getClientExtensionResults()
  });
}

async function verifyFingerprint() {
  if (!window.PublicKeyCredential) throw new Error('This browser does not support WebAuthn.');
  const opts = await wa_post('/webauthn/login/options');
  opts.challenge = b64uToBuf(opts.challenge);
  (opts.allowCredentials || []).forEach(c => c.id = b64uToBuf(c.id));
  const cred = await navigator.credentials.get({publicKey: opts});
  return wa_post('/webauthn/login/verify', {
    id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
    response: {
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
    },
    clientExtensionResults: cred.getClientExtensionResults()
  });
}
