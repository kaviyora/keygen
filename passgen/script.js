// ===== Character Sets =====
const CHARS = {
  uppercase:        'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  uppercase_safe:   'ACDEFGHJKLMNPQRSTUVWXYZ',       // excludes B, I, O
  lowercase:        'abcdefghijklmnopqrstuvwxyz',
  lowercase_safe:   'acdefghjkmnpqrstuvwxyz',         // excludes b, i, l, o
  numbers:          '0123456789',
  numbers_safe:     '23456789',                        // excludes 0, 1
  special:          '!@#$%^&*()_+-=[]{}|;:,.<>?',
};

// ===== State =====
let currentPassword = '';
let toastTimer = null;

// ===== DOM Helpers =====
const $ = id => document.getElementById(id);

// ===== On Load =====
window.addEventListener('DOMContentLoaded', () => {
  updateSliderFill($('lengthSlider'));
  generatePassword();
});

// ===== Update Slider Length Display =====
function updateLength(value) {
  $('lengthDisplay').textContent = value;
  updateSliderFill($('lengthSlider'));
  generatePassword();
}

function updateSliderFill(slider) {
  const min = Number(slider.min);
  const max = Number(slider.max);
  const val = Number(slider.value);
  const pct = ((val - min) / (max - min)) * 100;
  slider.style.background = `linear-gradient(to right, #7c5cfc ${pct}%, rgba(255,255,255,0.07) ${pct}%)`;
}

// ===== Build Charset =====
function buildCharset() {
  const excludeAmbiguous = $('excludeAmbiguous').checked;
  const useUpper   = $('uppercase').checked;
  const useLower   = $('lowercase').checked;
  const useNumbers = $('numbers').checked;
  const useSpecial = $('special').checked;

  let charset = '';
  const pool = {
    uppercase: excludeAmbiguous ? CHARS.uppercase_safe : CHARS.uppercase,
    lowercase: excludeAmbiguous ? CHARS.lowercase_safe : CHARS.lowercase,
    numbers:   excludeAmbiguous ? CHARS.numbers_safe   : CHARS.numbers,
    special:   CHARS.special,
  };

  if (useUpper)   charset += pool.uppercase;
  if (useLower)   charset += pool.lowercase;
  if (useNumbers) charset += pool.numbers;
  if (useSpecial) charset += pool.special;

  return { charset, pool, useUpper, useLower, useNumbers, useSpecial };
}

// ===== Cryptographically Secure Random =====
function secureRandom(max) {
  const array = new Uint32Array(1);
  crypto.getRandomValues(array);
  return array[0] % max;
}

// ===== Generate a Single Password =====
function generateOne(length) {
  const { charset, pool, useUpper, useLower, useNumbers, useSpecial } = buildCharset();

  if (!charset) return '';

  const noRepeat = $('noRepeat').checked;
  let availableChars = noRepeat ? charset.split('') : null;

  // Clamp length if no-repeat and charset is small
  const effectiveLength = noRepeat
    ? Math.min(length, charset.length)
    : length;

  // Build password guaranteeing each selected type appears at least once
  let password = [];

  // Guarantee at least 1 of each required type
  const required = [];
  if (useUpper)   required.push({ pool: pool.uppercase });
  if (useLower)   required.push({ pool: pool.lowercase });
  if (useNumbers) required.push({ pool: pool.numbers });
  if (useSpecial) required.push({ pool: pool.special });

  for (const req of required) {
    if (password.length >= effectiveLength) break;
    let chars = req.pool.split('');
    if (noRepeat) {
      chars = chars.filter(c => availableChars.includes(c));
      if (!chars.length) continue;
    }
    const c = chars[secureRandom(chars.length)];
    password.push(c);
    if (noRepeat) {
      availableChars = availableChars.filter(ch => ch !== c);
    }
  }

  // Fill remaining length
  while (password.length < effectiveLength) {
    let pool = noRepeat ? availableChars : charset.split('');
    if (!pool.length) break;
    const c = pool[secureRandom(pool.length)];
    password.push(c);
    if (noRepeat) {
      availableChars = availableChars.filter(ch => ch !== c);
    }
  }

  // Shuffle (Fisher-Yates with crypto random)
  for (let i = password.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [password[i], password[j]] = [password[j], password[i]];
  }

  return password.join('');
}

// ===== Assess Strength =====
function assessStrength(password) {
  if (!password) return { level: 0, label: '—', color: 'transparent' };

  let score = 0;
  const len = password.length;
  const hasUpper   = /[A-Z]/.test(password);
  const hasLower   = /[a-z]/.test(password);
  const hasNumber  = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);

  const typeCount = [hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;

  // Length scoring
  if (len >= 8)  score += 1;
  if (len >= 12) score += 1;
  if (len >= 16) score += 1;
  if (len >= 24) score += 1;

  // Complexity scoring
  score += typeCount;

  // Shannon entropy estimate
  let charsetSize = 0;
  if (hasUpper)   charsetSize += 26;
  if (hasLower)   charsetSize += 26;
  if (hasNumber)  charsetSize += 10;
  if (hasSpecial) charsetSize += 32;

  const entropy = len * Math.log2(charsetSize || 1);
  if (entropy > 50)  score += 1;
  if (entropy > 80)  score += 1;
  if (entropy > 100) score += 1;

  const levels = [
    { min: 0,  label: 'Very Weak', color: '#ef4444', pct: 15 },
    { min: 3,  label: 'Weak',      color: '#f97316', pct: 30 },
    { min: 5,  label: 'Fair',      color: '#f59e0b', pct: 50 },
    { min: 7,  label: 'Strong',    color: '#22c55e', pct: 75 },
    { min: 9,  label: 'Very Strong', color: '#10b981', pct: 100 },
  ];

  let result = levels[0];
  for (const lvl of levels) {
    if (score >= lvl.min) result = lvl;
  }

  return result;
}

// ===== Main Generate Function =====
function generatePassword() {
  const length   = Number($('lengthSlider').value);
  const quantity = Math.max(1, Math.min(20, Number($('quantityInput').value) || 1));

  const { charset } = buildCharset();

  if (!charset) {
    $('passwordOutput').value = '';
    $('passwordOutput').placeholder = '⚠️ Select at least one character type';
    updateStrength('');
    $('multipleOutput').style.display = 'none';
    return;
  }

  $('passwordOutput').placeholder = 'Your password will appear here...';

  const passwords = Array.from({ length: quantity }, () => generateOne(length));
  currentPassword = passwords[0];

  $('passwordOutput').value = currentPassword;
  updateStrength(currentPassword);

  // Multiple passwords
  const multiDiv = $('multipleOutput');
  if (quantity > 1) {
    multiDiv.innerHTML = `
      <div style="font-size:0.8rem; color:var(--text-muted); margin-bottom:4px; padding-left:2px;">All Generated Passwords</div>
      ${passwords.map((pw, i) => `
        <div class="pw-item">
          <span class="pw-text" title="${pw}">${pw}</span>
          <button class="pw-copy-btn" onclick="copyText('${escapeForAttr(pw)}', this)">Copy</button>
        </div>
      `).join('')}
    `;
    multiDiv.style.display = 'flex';
  } else {
    multiDiv.style.display = 'none';
  }

  // Animate the generate button
  const btn = document.querySelector('.generate-btn');
  btn.style.transform = 'scale(0.97)';
  setTimeout(() => btn.style.transform = '', 150);
}

// ===== Escape for inline onclick attribute =====
function escapeForAttr(str) {
  return str.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

// ===== Update Strength Meter =====
function updateStrength(password) {
  const { label, color, pct } = assessStrength(password);
  const bar  = $('strengthBar');
  const text = $('strengthText');
  bar.style.width      = password ? `${pct}%` : '0%';
  bar.style.background = color;
  text.textContent     = label;
  text.style.color     = color;
}

// ===== Copy Main Password =====
function copyPassword() {
  if (!currentPassword) return;
  copyText(currentPassword);
}

// ===== Generic Copy =====
function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    showToast('✅ Copied to clipboard!');
    if (btn) {
      const orig = btn.textContent;
      btn.textContent = '✓';
      setTimeout(() => btn.textContent = orig, 1500);
    }
  }).catch(() => {
    // Fallback
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast('✅ Copied to clipboard!');
  });
}

// ===== Toast =====
function showToast(message) {
  const toast = $('toast');
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 2000);
}
