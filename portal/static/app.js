/* Page behaviour. Uses Alpine's CSP build (no eval), so the strict Content-Security-Policy holds.
   Every form still works with JavaScript off: this only adds conveniences, and the server checks everything again. */

// ---- shared helpers for the details form (the server applies the same rules: core/cases.py) ----------------------
const DETAIL_FIELDS = ['permanent_address', 'location', 'phone', 'email'];
const DETAIL_MESSAGES = {
  permanent_address: 'Enter your permanent address.',
  location: 'Enter your current city or town.',
  phone: 'Enter exactly 10 digits, numbers only.',
  email: 'Enter a real email address, like name@gmail.com.',
};
const RESERVED_DOMAINS = ['example.com', 'example.org', 'example.net'];     // reserved for documentation (RFC 2606)
const RESERVED_TLDS = ['example', 'test', 'invalid', 'localhost', 'local'];

function emailLooksReal(value) {
  if (!value || value.length > 254 || value !== value.trim()) { return false; }
  const at = value.indexOf('@');
  if (at < 1 || value.indexOf('@', at + 1) !== -1) { return false; }
  const local = value.slice(0, at);
  const labels = value.slice(at + 1).toLowerCase().split('.');
  if (!/^[A-Za-z0-9._%+-]{1,64}$/.test(local) || local.startsWith('.') || local.endsWith('.') || local.includes('..')) { return false; }
  if (labels.length < 2 || !labels.every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) { return false; }
  const tld = labels[labels.length - 1];
  return /^[a-z]{2,24}$/.test(tld) && !RESERVED_TLDS.includes(tld) && !RESERVED_DOMAINS.includes(labels.slice(-2).join('.'));
}

// Keep digits only. A pasted "+91 98765 43210" or "098765 43210" loses its country code / leading zero.
function tidyPhone(value) {
  let digits = value.replace(/[^0-9]/g, '');
  if (digits.length === 12 && digits.startsWith('91')) { digits = digits.slice(2); }
  else if (digits.length === 11 && digits.startsWith('0')) { digits = digits.slice(1); }
  return digits.slice(0, 10);
}

function detailProblem(name, raw) {
  const value = (raw || '').trim();
  if (name === 'permanent_address') {
    if (!value) { return DETAIL_MESSAGES.permanent_address; }
    return value.length > 500 ? 'Address is too long (500 characters at most).' : '';
  }
  if (name === 'location') {
    if (!value) { return DETAIL_MESSAGES.location; }
    return value.length > 200 ? 'Location is too long (200 characters at most).' : '';
  }
  if (name === 'phone') { return /^[0-9]{10}$/.test(value) ? '' : DETAIL_MESSAGES.phone; }
  if (name === 'email') { return emailLooksReal(value) ? '' : DETAIL_MESSAGES.email; }
  return '';
}

document.addEventListener('alpine:init', () => {
  // Locks the buttons after submitting so a double-click cannot send twice.
  // Deferred with setTimeout so the clicked button's value is still included in the submission.
  const lockLater = (self) => { setTimeout(() => { self.busy = true; }, 0); };

  Alpine.data('guard', () => ({
    busy: false,
    get blocked() { return this.busy; },
    lock() { lockLater(this); },
  }));

  Alpine.data('otp', () => ({
    busy: false,
    len: 0,
    get blocked() { return this.busy || this.len !== 6; },
    clean() {
      const el = this.$refs.code;
      el.value = el.value.replace(/\D/g, '').slice(0, 6);
      this.len = el.value.length;
    },
    lock() { lockLater(this); },
  }));

  // "Send me a new code": disabled while the server-set wait is running, with a live countdown.
  // The server enforces the wait itself; this only shows it.
  Alpine.data('resend', () => ({
    busy: false,
    left: 0,
    endsAt: 0,
    timer: null,
    init() {
      const seconds = parseInt(this.$el.dataset.wait, 10) || 0;
      this.left = seconds;
      if (seconds > 0) {
        this.endsAt = Date.now() + seconds * 1000;          // timestamp-based, so a throttled background tab stays right
        this.timer = setInterval(() => { this.tick(); }, 500);
      }
    },
    tick() {
      this.left = Math.max(0, Math.ceil((this.endsAt - Date.now()) / 1000));
      if (this.left === 0 && this.timer) { clearInterval(this.timer); this.timer = null; }
    },
    get blocked() { return this.busy || this.left > 0; },
    get clock() { return Math.floor(this.left / 60) + ':' + String(this.left % 60).padStart(2, '0'); },
    get label() { return this.left > 0 ? 'Send a new code in ' + this.clock : 'Send me a new code'; },
    lock() { lockLater(this); },
  }));

  Alpine.data('notice', () => ({
    busy: false,
    agreed: false,
    message: '',
    max: 1000,
    get blocked() { return this.busy || !this.agreed; },
    get busyOnly() { return this.busy; },
    get queryBlocked() { return this.busy || this.message.trim().length === 0; },
    get remaining() { return this.max - this.message.length; },
    lock() { lockLater(this); },
  }));

  // The details form: a red border and a red message under each field that is wrong, shown once the field has
  // been visited; the submit button stays disabled until every field is right.
  Alpine.data('details', () => ({
    busy: false,
    ok: false,
    touched: { permanent_address: false, location: false, phone: false, email: false },
    shown: { permanent_address: '', location: '', phone: '', email: '' },
    bad: { permanent_address: false, location: false, phone: false, email: false },
    init() {
      try {                                                   // fields the server already complained about
        const preset = JSON.parse(this.$el.dataset.errors || '{}');
        Object.keys(preset).forEach((name) => { if (name in this.touched) { this.touched[name] = true; } });
      } catch (err) { /* the server rendered the messages itself */ }
      this.refresh(null);
    },
    get blocked() { return this.busy || !this.ok; },
    get waiting() { return !this.busy && !this.ok; },
    refresh(event) {
      if (event && event.target && event.target.name === 'phone') { event.target.value = tidyPhone(event.target.value); }
      let all = true;
      DETAIL_FIELDS.forEach((name) => {
        const message = detailProblem(name, this.$refs[name].value);
        if (message) { all = false; }
        if (this.touched[name]) { this.shown[name] = message; this.bad[name] = message !== ''; }
      });
      this.ok = all;
    },
    touch(event) {
      if (event && event.target && event.target.name in this.touched) { this.touched[event.target.name] = true; }
      this.refresh(null);
    },
    lock() { lockLater(this); },
  }));
});

// If the browser restores this page from its back/forward cache, buttons would stay locked: reload instead.
window.addEventListener('pageshow', (event) => {
  if (event.persisted) { window.location.reload(); }
});
