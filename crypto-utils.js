// دوال التشفير والتحقق لكلمات المرور (PBKDF2-SHA256)
// يجب تضمين هذا الملف في <script> قبل أي كود يستخدم hashPassword/verifyPassword

// توليد salt عشوائي (base64)
function generateSalt(length = 16) {
  const array = new Uint8Array(length);
  window.crypto.getRandomValues(array);
  return btoa(String.fromCharCode.apply(null, array));
}

// دوال تشفير وفك تشفير نصوص عامة باستخدام AES-GCM
const CryptoUtils = {
  // تشفير نص
  async encrypt(plainText, secret) {
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      'raw', encoder.encode(secret), 'PBKDF2', false, ['deriveBits', 'deriveKey']
    );
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const key = await window.crypto.subtle.deriveKey({
      name: 'PBKDF2',
      salt,
      iterations: 100000,
      hash: 'SHA-256'
    }, keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, key, encoder.encode(plainText)
    );
    // دمج salt و iv و البيانات المشفرة في base64
    const result = new Uint8Array(salt.length + iv.length + encrypted.byteLength);
    result.set(salt, 0);
    result.set(iv, salt.length);
    result.set(new Uint8Array(encrypted), salt.length + iv.length);
    return btoa(String.fromCharCode.apply(null, result));
  },
  // فك تشفير نص
  async decrypt(cipherText, secret) {
    const data = Uint8Array.from(atob(cipherText), c => c.charCodeAt(0));
    const salt = data.slice(0, 16);
    const iv = data.slice(16, 28);
    const encrypted = data.slice(28);
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      'raw', encoder.encode(secret), 'PBKDF2', false, ['deriveBits', 'deriveKey']
    );
    const key = await window.crypto.subtle.deriveKey({
      name: 'PBKDF2',
      salt,
      iterations: 100000,
      hash: 'SHA-256'
    }, keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv }, key, encrypted
    );
    return new TextDecoder().decode(decrypted);
  }
};

// تحويل base64 إلى Uint8Array
function base64ToBytes(b64) {
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}
// تحويل Uint8Array إلى base64
function bytesToBase64(bytes) {
  return btoa(String.fromCharCode.apply(null, bytes));
}

// hashPassword(plain) => {alg, iterations, salt, hash}
async function hashPassword(plain, iterations = 150000) {
  const encoder = new TextEncoder();
  const salt = generateSalt(16);
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw', encoder.encode(plain), {name: 'PBKDF2'}, false, ['deriveBits']
  );
  const derivedBits = await window.crypto.subtle.deriveBits({
    name: 'PBKDF2',
    salt: base64ToBytes(salt),
    iterations,
    hash: 'SHA-256'
  }, keyMaterial, 256);
  const hash = bytesToBase64(new Uint8Array(derivedBits));
  return {alg: 'PBKDF2-SHA256', iterations, salt, hash};
}

// verifyPassword(stored, plain) => true/false
async function verifyPassword(stored, plain) {
  if (typeof stored === 'string') {
    // legacy: نص عادي
    return stored === plain;
  }
  if (!stored || !stored.alg || !stored.salt || !stored.hash) return false;
  const encoder = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw', encoder.encode(plain), {name: 'PBKDF2'}, false, ['deriveBits']
  );
  const derivedBits = await window.crypto.subtle.deriveBits({
    name: 'PBKDF2',
    salt: base64ToBytes(stored.salt),
    iterations: stored.iterations || 150000,
    hash: 'SHA-256'
  }, keyMaterial, 256);
  const hash = bytesToBase64(new Uint8Array(derivedBits));
  return hash === stored.hash;
}

// دالة هجرة جميع المستخدمين legacy (تشغيلها من حساب المدير)
async function migrateAllPlaintextUsers() {
  const snap = await db.ref('users').once('value');
  const users = snap.val() || {};
  for (const [username, data] of Object.entries(users)) {
    if (typeof data.password === 'string') {
      const hashObj = await hashPassword(data.password);
      await db.ref('users/' + username + '/password').set(hashObj);
    }
  }

  alert('تم تحويل جميع كلمات المرور القديمة إلى صيغة مشفرة.');
}
