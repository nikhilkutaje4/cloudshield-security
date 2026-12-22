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
    credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body || {})
  });
