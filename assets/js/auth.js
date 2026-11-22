document.addEventListener('DOMContentLoaded', () => {
  const strengthValue = (password) => {
    let score = 0;
    if (password.length >= 8) score += 1;
    if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 1;
    if (/\d/.test(password)) score += 1;
    if (/[^A-Za-z0-9]/.test(password) && password.length >= 10) score += 1;
    if (score <= 1) return 'Weak';
    if (score === 2) return 'Medium';
    return 'Strong';
  };

  document.querySelectorAll('[data-strength-for]').forEach((meter) => {
    const input = document.getElementById(meter.getAttribute('data-strength-for'));
    const label = meter.querySelector('span');
    if (!input || !label) return;
    const update = () => {
      label.textContent = strengthValue(input.value);
    };
    input.addEventListener('input', update);
    update();
  });

  const lock = document.getElementById('lock-count');
  if (lock) {
    let left = parseInt(lock.textContent, 10) || 0;
    const tick = () => {
      left -= 1;
      lock.textContent = String(Math.max(0, left));
      if (left <= 0) {
        window.location.reload();
      }
    };
    setInterval(tick, 1000);
  }

  const idleLeft = parseInt(document.body.getAttribute('data-idle-left') || '0', 10);
  if (idleLeft > 0) {
    const warnAt = Math.max(0, idleLeft - 60);
    setTimeout(() => {
      const note = document.createElement('div');
      note.className = 'idle-banner';
      note.textContent = 'Your session will expire in 1 minute due to inactivity.';
      document.body.appendChild(note);
    }, warnAt * 1000);
    setTimeout(() => {
      window.location.href = 'login.php?timeout=1';
    }, idleLeft * 1000);
  }

  const registerForm = document.getElementById('register-form');
  if (registerForm) {
    registerForm.addEventListener('submit', (event) => {
      const password = registerForm.querySelector('[name="password"]');
      if (password && strengthValue(password.value) === 'Weak') {
        event.preventDefault();
        alert('Weak passwords cannot be submitted.');
      }
    });
  }
});
