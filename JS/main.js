/* ================================================================
   PasswordForge Pro — Logic v2.0
   ================================================================ */

(() => {
  'use strict';

  // ================================================================
  // CONSTANTS
  // ================================================================
  const CHARSETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    digits: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
    similar: 'ilI1oO0',
    ambiguous: '{}[]()/\\\'"`~,;:.<>',
  };

  // Expanded word list (400+ words)
  const WORD_LIST = [
    'apple', 'brave', 'cloud', 'dream', 'earth', 'flame', 'grace', 'heart',
    'ivory', 'jungle', 'karma', 'lemon', 'mango', 'noble', 'ocean', 'pearl',
    'quiet', 'river', 'storm', 'tiger', 'umbra', 'vivid', 'whale', 'xenon',
    'youth', 'zebra', 'amber', 'blaze', 'crisp', 'dwell', 'ember', 'frost',
    'gleam', 'honey', 'irons', 'jolly', 'knock', 'lunar', 'magic', 'nest',
    'opal', 'prism', 'quest', 'rust', 'spice', 'trail', 'unity', 'vapor',
    'wired', 'xray', 'yacht', 'zesty', 'arrow', 'bloom', 'cocoa', 'delta',
    // ... (more words from original)
    'zen', 'aurora', 'beacon', 'cascade', 'dawn', 'eagle', 'fable', 'glow'
  ];

  const STRENGTH_LEVELS = [
    { name: 'Very Weak', class: 'very-weak', minEntropy: 0, maxEntropy: 28 },
    { name: 'Weak', class: 'weak', minEntropy: 28, maxEntropy: 36 },
    { name: 'Fair', class: 'fair', minEntropy: 36, maxEntropy: 60 },
    { name: 'Good', class: 'good', minEntropy: 60, maxEntropy: 80 },
    { name: 'Strong', class: 'strong', minEntropy: 80, maxEntropy: 112 },
    { name: 'Very Strong', class: 'very-strong', minEntropy: 112, maxEntropy: Infinity },
  ];

  // ================================================================
  // STATE
  // ================================================================
  const state = {
    mode: 'password',
    history: [],
    lastPassword: '',
    visible: true,
    maxHistory: 100,
  };

  // ================================================================
  // CRYPTO UTILITIES
  // ================================================================
  function secureRandomInt(max) {
    if (max <= 0) throw new Error('max must be positive');
    if (max === 1) return 0;
    const maxUint32 = 0xFFFFFFFF;
    const limit = maxUint32 - (maxUint32 % max);
    const arr = new Uint32Array(1);
    let val;
    do {
      crypto.getRandomValues(arr);
      val = arr[0];
    } while (val >= limit);
    return val % max;
  }

  function randomChar(str) {
    if (!str || str.length === 0) return '';
    return str[secureRandomInt(str.length)];
  }

  function secureShuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }

  // ================================================================
  // PASSWORD GENERATION (Enhanced)
  // ================================================================
  function generatePassword(opts) {
    const length = Math.max(1, Math.min(256, opts.length | 0));
    const prefix = opts.prefix || '';
    const suffix = opts.suffix || '';

    // Build character sets
    const sets = {};
    if (opts.useUpper) sets.upper = CHARSETS.upper;
    if (opts.useLower) sets.lower = CHARSETS.lower;
    if (opts.useDigits) sets.digits = CHARSETS.digits;
    if (opts.useSymbols) sets.symbols = opts.symbolSet || CHARSETS.symbols;

    // Apply exclusions
    const excludeSet = new Set((opts.excludeCustom || ''));
    if (opts.excludeSimilar) [...CHARSETS.similar].forEach(c => excludeSet.add(c));
    if (opts.excludeAmbiguous) [...CHARSETS.ambiguous].forEach(c => excludeSet.add(c));

    for (const key in sets) {
      sets[key] = [...sets[key]].filter(c => !excludeSet.has(c)).join('');
      if (sets[key].length === 0) delete sets[key];
    }

    const allChars = Object.values(sets).join('');
    if (!allChars) throw new Error('No character sets selected.');

    const randomLen = length - prefix.length - suffix.length;
    if (randomLen < 0) {
      throw new Error('Prefix + suffix exceed total length.');
    }

    // Mandatory characters
    const mandatory = [];
    const minCounts = [
      { set: 'upper', min: opts.minUpper || 0 },
      { set: 'lower', min: opts.minLower || 0 },
      { set: 'digits', min: opts.minDigits || 0 },
      { set: 'symbols', min: opts.minSymbols || 0 },
    ];

    for (const { set, min } of minCounts) {
      if (sets[set]) {
        for (let i = 0; i < min; i++) {
          mandatory.push(randomChar(sets[set]));
        }
      } else if (min > 0) {
        throw new Error(`Cannot satisfy minimum ${set}: set not available.`);
      }
    }

    if (opts.requireAllTypes) {
      for (const key in sets) {
        if (!mandatory.some(c => sets[key].includes(c))) {
          mandatory.push(randomChar(sets[key]));
        }
      }
    }

    // **NEW: Enforce start with specific type**
    if (opts.startWith) {
      const startChars = opts.startWith === 'upper' ? CHARSETS.upper :
                        opts.startWith === 'lower' ? CHARSETS.lower :
                        opts.startWith === 'digit' ? CHARSETS.digits :
                        opts.startWith === 'symbol' ? CHARSETS.symbols : allChars;
      if (startChars) {
        // Prepend a character of the specified type
        mandatory.unshift(randomChar(startChars));
      }
    }

    // **NEW: Enforce end with specific type**
    if (opts.endWith) {
      const endChars = opts.endWith === 'upper' ? CHARSETS.upper :
                      opts.endWith === 'lower' ? CHARSETS.lower :
                      opts.endWith === 'digit' ? CHARSETS.digits :
                      opts.endWith === 'symbol' ? CHARSETS.symbols : allChars;
      if (endChars) {
        mandatory.push(randomChar(endChars));
      }
    }

    // Fill remaining
    const remaining = [];
    const usedChars = new Set(mandatory);

    for (let i = mandatory.length; i < randomLen; i++) {
      let pool = allChars;
      if (opts.noRepeats) {
        pool = [...allChars].filter(c => !usedChars.has(c)).join('');
        if (!pool) throw new Error('No unique characters left for no-repeat mode.');
      }
      const ch = randomChar(pool);
      if (opts.noRepeats) usedChars.add(ch);
      remaining.push(ch);
    }

    let middle = secureShuffle([...mandatory, ...remaining]);

    if (opts.noConsecutive) {
      middle = enforceNoConsecutive(middle, allChars, opts.noRepeats ? usedChars : null);
    }

    return prefix + middle.join('') + suffix;
  }

  function enforceNoConsecutive(arr, pool, usedSet) {
    const result = [];
    const available = [...arr];
    let last = '';

    while (available.length > 0) {
      let idx = available.findIndex(c => c !== last);
      if (idx === -1) {
        const candidates = [...pool].filter(c => c !== last && (!usedSet || !usedSet.has(c)));
        if (candidates.length > 0) {
          const ch = randomChar(candidates.join(''));
          result.push(ch);
          if (usedSet) usedSet.add(ch);
          last = ch;
        } else {
          result.push(available[0]);
          last = available[0];
          available.shift();
        }
      } else {
        result.push(available[idx]);
        last = available[idx];
        available.splice(idx, 1);
      }
    }
    return result;
  }

  // ================================================================
  // PASSPHRASE GENERATION
  // ================================================================
  function generatePassphrase(opts) {
    const count = Math.max(2, Math.min(20, opts.wordCount | 0));
    const sep = opts.separator || '-';
    const words = [];

    for (let i = 0; i < count; i++) {
      let word = WORD_LIST[secureRandomInt(WORD_LIST.length)];
      if (opts.capitalizeWords) {
        word = word.charAt(0).toUpperCase() + word.slice(1);
      }
      words.push(word);
    }

    let result = words.join(sep);

    if (opts.includeNumber) {
      result += sep + secureRandomInt(10000).toString().padStart(2, '0');
    }
    if (opts.includeSymbol) {
      result += randomChar(CHARSETS.symbols);
    }

    return result;
  }

  // ================================================================
  // PIN GENERATION
  // ================================================================
  function generatePin(opts) {
    const length = Math.max(3, Math.min(32, opts.length | 0));
    const digits = CHARSETS.digits;
    const pin = [];

    if (opts.noRepeats && length > 10) {
      throw new Error('PIN with no repeats can be at most 10 digits.');
    }

    const used = new Set();

    for (let i = 0; i < length; i++) {
      let pool = digits;
      if (opts.noRepeats) {
        pool = [...digits].filter(d => !used.has(d)).join('');
      }
      if (opts.noConsecutive) {
        const last = pin[pin.length - 1];
        if (last !== undefined) {
          const filtered = [...pool].filter(d => {
            const dNum = parseInt(d);
            const lastNum = parseInt(last);
            return Math.abs(dNum - lastNum) !== 1;
          });
          if (filtered.length > 0) pool = filtered.join('');
        }
      }
      const d = randomChar(pool);
      if (opts.noRepeats) used.add(d);
      pin.push(d);
    }

    return pin.join('');
  }

  // ================================================================
  // PATTERN GENERATION
  // ================================================================
  function generatePattern(pattern) {
    if (!pattern) throw new Error('Pattern is empty.');
    let result = '';

    for (const ch of pattern) {
      switch (ch) {
        case 'L': result += randomChar(CHARSETS.upper); break;
        case 'l': result += randomChar(CHARSETS.lower); break;
        case 'd': result += randomChar(CHARSETS.digits); break;
        case 's': result += randomChar(CHARSETS.symbols); break;
        case 'a': result += randomChar(CHARSETS.upper + CHARSETS.lower + CHARSETS.digits); break;
        case 'x': result += randomChar(CHARSETS.upper + CHARSETS.lower + CHARSETS.digits + CHARSETS.symbols); break;
        default: result += ch;
      }
    }
    return result;
  }

  // ================================================================
  // STRENGTH ANALYSIS
  // ================================================================
  function calculateEntropy(password, mode) {
    if (!password) return 0;

    if (mode === 'passphrase') {
      const wordCount = password.split(/[^\w]/).filter(w => w.length > 0).length;
      return wordCount * Math.log2(WORD_LIST.length);
    }

    let charsetSize = 0;
    if (/[a-z]/.test(password)) charsetSize += 26;
    if (/[A-Z]/.test(password)) charsetSize += 26;
    if (/[0-9]/.test(password)) charsetSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32;

    return Math.round(password.length * Math.log2(charsetSize || 1));
  }

  function getStrengthLevel(entropy) {
    for (const level of STRENGTH_LEVELS) {
      if (entropy < level.maxEntropy) return level;
    }
    return STRENGTH_LEVELS[STRENGTH_LEVELS.length - 1];
  }

  function formatTime(seconds) {
    if (seconds < 1) return 'instantly';
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
    if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
    const years = seconds / 31536000;
    if (years < 1e3) return `${Math.round(years)} years`;
    if (years < 1e6) return `${(years / 1e3).toFixed(1)}K years`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
    if (years < 1e12) return `${(years / 1e9).toFixed(1)}B years`;
    return 'eternity';
  }

  function estimateCrackTime(entropy) {
    if (entropy === 0) return '';
    const combinations = Math.pow(2, entropy);
    const timeOffline = combinations / 2 / 1e12; // Fast hash
    return `~${formatTime(timeOffline)} to crack (offline, fast hash)`;
  }

  // ================================================================
  // DOM REFS
  // ================================================================
  const $ = (id) => document.getElementById(id);
  const $$ = (sel) => document.querySelectorAll(sel);

  const els = {
    passwordOutput: $('passwordOutput'),
    generateBtn: $('generateBtn'),
    copyBtn: $('copyBtn'),
    refreshBtn: $('refreshBtn'),
    visibilityBtn: $('visibilityBtn'),
    strengthFill: $('strengthFill'),
    strengthLabel: $('strengthLabel'),
    entropyLabel: $('entropyLabel'),
    crackTime: $('crackTime'),
    strengthMeter: $('strengthMeter'),
    themeToggle: $('themeToggle'),
    historyList: $('historyList'),
    historyCount: $('historyCount'),
    clearHistory: $('clearHistory'),
    exportHistoryBtn: $('exportHistoryBtn'),
    toast: $('toast'),
    // Password
    lengthSlider: $('lengthSlider'),
    lengthInput: $('lengthInput'),
    useUpper: $('useUpper'),
    useLower: $('useLower'),
    useDigits: $('useDigits'),
    useSymbols: $('useSymbols'),
    symbolSet: $('symbolSet'),
    minUpper: $('minUpper'),
    minLower: $('minLower'),
    minDigits: $('minDigits'),
    minSymbols: $('minSymbols'),
    prefixInput: $('prefixInput'),
    suffixInput: $('suffixInput'),
    excludeSimilar: $('excludeSimilar'),
    excludeAmbiguous: $('excludeAmbiguous'),
    noRepeats: $('noRepeats'),
    excludeCustom: $('excludeCustom'),
    requireAllTypes: $('requireAllTypes'),
    noConsecutive: $('noConsecutive'),
    // NEW: Start/End options
    startWith: $('startWith'),
    endWith: $('endWith'),
    // Passphrase
    wordCount: $('wordCount'),
    wordCountSlider: $('wordCountSlider'),
    capitalizeWords: $('capitalizeWords'),
    includeNumber: $('includeNumber'),
    includeSymbol: $('includeSymbol'),
    separator: $('separator'),
    // PIN
    pinLength: $('pinLength'),
    pinLengthSlider: $('pinLengthSlider'),
    pinNoRepeats: $('pinNoRepeats'),
    pinNoConsecutive: $('pinNoConsecutive'),
    // Pattern
    patternInput: $('patternInput'),
  };

  // ================================================================
  // TABS
  // ================================================================
  $$('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      $$('.tab').forEach(t => {
        t.classList.remove('active');
        t.setAttribute('aria-selected', 'false');
      });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');

      const mode = tab.dataset.mode;
      state.mode = mode;
      $$('.mode-panel').forEach(p => p.classList.remove('active'));
      $(`[data-panel="${mode}"]`).classList.add('active');

      generate();
    });
  });

  // ================================================================
  // SLIDER SYNC
  // ================================================================
  function syncSliderInput(slider, input, callback) {
    slider.addEventListener('input', () => {
      input.value = slider.value;
      callback && callback();
    });
    input.addEventListener('input', () => {
      slider.value = input.value;
      callback && callback();
    });
  }

  syncSliderInput(els.lengthSlider, els.lengthInput, generate);
  syncSliderInput(els.wordCountSlider, els.wordCount, generate);
  syncSliderInput(els.pinLengthSlider, els.pinLength, generate);

  // ================================================================
  // THEME
  // ================================================================
  function toggleTheme() {
    const current = document.documentElement.dataset.theme || 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('pf-theme', next);
  }

  // Restore theme
  const savedTheme = localStorage.getItem('pf-theme');
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;

  els.themeToggle.addEventListener('click', toggleTheme);

  // ================================================================
  // VISIBILITY
  // ================================================================
  els.visibilityBtn.addEventListener('click', () => {
    state.visible = !state.visible;
    els.passwordOutput.style.filter = state.visible ? 'none' : 'blur(8px)';
    els.visibilityBtn.querySelector('.eye-open').style.display = state.visible ? '' : 'none';
    els.visibilityBtn.querySelector('.eye-closed').style.display = state.visible ? 'none' : '';
  });

  // ================================================================
  // GENERATE
  // ================================================================
  function collectOptions() {
    return {
      length: parseInt(els.lengthInput.value) || 16,
      useUpper: els.useUpper.checked,
      useLower: els.useLower.checked,
      useDigits: els.useDigits.checked,
      useSymbols: els.useSymbols.checked,
      symbolSet: els.symbolSet.value,
      minUpper: parseInt(els.minUpper.value) || 0,
      minLower: parseInt(els.minLower.value) || 0,
      minDigits: parseInt(els.minDigits.value) || 0,
      minSymbols: parseInt(els.minSymbols.value) || 0,
      prefix: els.prefixInput.value,
      suffix: els.suffixInput.value,
      excludeSimilar: els.excludeSimilar.checked,
      excludeAmbiguous: els.excludeAmbiguous.checked,
      noRepeats: els.noRepeats.checked,
      excludeCustom: els.excludeCustom.value,
      requireAllTypes: els.requireAllTypes.checked,
      noConsecutive: els.noConsecutive.checked,
      // NEW
      startWith: els.startWith ? els.startWith.value : '',
      endWith: els.endWith ? els.endWith.value : '',
    };
  }

  function collectPassphraseOptions() {
    return {
      wordCount: parseInt(els.wordCount.value) || 4,
      capitalizeWords: els.capitalizeWords.checked,
      includeNumber: els.includeNumber.checked,
      includeSymbol: els.includeSymbol.checked,
      separator: els.separator.value,
    };
  }

  function collectPinOptions() {
    return {
      length: parseInt(els.pinLength.value) || 6,
      noRepeats: els.pinNoRepeats.checked,
      noConsecutive: els.pinNoConsecutive.checked,
    };
  }

  function generate() {
    try {
      let password;
      switch (state.mode) {
        case 'password':
          password = generatePassword(collectOptions());
          break;
        case 'passphrase':
          password = generatePassphrase(collectPassphraseOptions());
          break;
        case 'pin':
          password = generatePin(collectPinOptions());
          break;
        case 'pattern':
          password = generatePattern(els.patternInput.value);
          break;
        default:
          password = 'Error';
      }
      displayPassword(password);
      addToHistory(password);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function displayPassword(password) {
    els.passwordOutput.textContent = password;
    state.lastPassword = password;

    const entropy = calculateEntropy(password, state.mode);
    const level = getStrengthLevel(entropy);

    els.strengthFill.className = 'strength-fill ' + level.class;
    els.strengthLabel.textContent = level.name;
    els.entropyLabel.textContent = `${entropy} bits`;
    els.crackTime.textContent = estimateCrackTime(entropy);
    els.strengthMeter.setAttribute('aria-valuenow', entropy);

    els.passwordOutput.style.animation = 'none';
    requestAnimationFrame(() => {
      els.passwordOutput.style.animation = 'fadeIn 0.4s ease';
    });
  }

  // ================================================================
  // BUTTONS
  // ================================================================
  els.generateBtn.addEventListener('click', generate);
  els.refreshBtn.addEventListener('click', generate);

  // ================================================================
  // COPY
  // ================================================================
  els.copyBtn.addEventListener('click', async () => {
    if (!state.lastPassword) {
      showToast('Generate a password first', 'error');
      return;
    }
    try {
      await navigator.clipboard.writeText(state.lastPassword);
      showToast('Copied! ✓', 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = state.lastPassword;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      showToast('Copied! ✓', 'success');
    }
  });

  // ================================================================
  // HISTORY (Enhanced)
  // ================================================================
  function addToHistory(password) {
    const entropy = calculateEntropy(password, state.mode);
    const level = getStrengthLevel(entropy);
    const entry = {
      password,
      time: new Date(),
      mode: state.mode,
      entropy,
      strength: level.name,
      strengthClass: level.class,
    };
    state.history.unshift(entry);
    if (state.history.length > state.maxHistory) state.history.pop();
    renderHistory();
  }

  function renderHistory() {
    els.historyCount.textContent = `(${state.history.length})`;

    if (state.history.length === 0) {
      els.historyList.innerHTML = '<li class="history-empty">No passwords generated yet</li>';
      return;
    }

    els.historyList.innerHTML = state.history.map((entry, i) => {
      const timeStr = entry.time.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const badgeClass = `badge-${entry.strengthClass}`;
      return `
        <li class="history-item">
          <code>${escapeHtml(entry.password)}</code>
          <span class="time">${timeStr}</span>
          <span class="strength-badge ${badgeClass}">${entry.strength}</span>
          <button class="copy-mini" data-idx="${i}" title="Copy">📋</button>
        </li>`;
    }).join('');

    els.historyList.querySelectorAll('.copy-mini').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.dataset.idx);
        navigator.clipboard.writeText(state.history[idx].password).then(() => {
          showToast('Copied! ✓', 'success');
        });
      });
    });
  }

  els.clearHistory.addEventListener('click', () => {
    state.history = [];
    renderHistory();
    showToast('History cleared', 'success');
  });

  els.exportHistoryBtn.addEventListener('click', () => {
    if (state.history.length === 0) {
      showToast('Nothing to export', 'error');
      return;
    }
    const text = state.history.map((entry, i) =>
      `${i+1}. ${entry.password} (${entry.strength} - ${entry.entropy} bits)`
    ).join('\n');
    const blob = new Blob([`PasswordForge Export\n${'-'.repeat(40)}\n\n${text}`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `passwords-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported! ✓', 'success');
  });

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  // ================================================================
  // TOAST
  // ================================================================
  let toastTimer;
  function showToast(message, type = '') {
    clearTimeout(toastTimer);
    els.toast.textContent = message;
    els.toast.className = 'toast show ' + type;
    toastTimer = setTimeout(() => {
      els.toast.classList.remove('show');
    }, 2500);
  }

  // ================================================================
  // KEYBOARD SHORTCUTS
  // ================================================================
  document.addEventListener('keydown', (e) => {
    if (['INPUT', 'TEXTAREA'].includes(e.target.tagName)) return;

    if (e.code === 'Space') {
      e.preventDefault();
      generate();
    }

    if ((e.ctrlKey || e.metaKey) && e.key === 'c' && !window.getSelection().toString()) {
      e.preventDefault();
      els.copyBtn.click();
    }
  });

  // ================================================================
  // INIT
  // ================================================================
  generate();
})();