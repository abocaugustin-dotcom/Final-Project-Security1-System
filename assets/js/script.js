document.addEventListener('DOMContentLoaded', () => {
  // Password visibility toggle with SVG icon switching
  const togglePasswordButtons = document.querySelectorAll('.toggle-password');

  togglePasswordButtons.forEach((button) => {
    button.addEventListener('click', () => {
      const field = button.closest('.password-field');
      if (!field) return;
      const passwordInput = field.querySelector('input');
      if (!passwordInput) return;
      const isHidden = passwordInput.type === 'password';
      passwordInput.type = isHidden ? 'text' : 'password';
      button.classList.toggle('is-visible', isHidden);
      button.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
    });
  });

  // IN-PLACE SEAMLESS AUTH FORM SWITCHER (No page reload)
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');

  const switchAuthForm = (target, updateHistory = true) => {
    if (!loginForm || !registerForm) return;

    // Clear previous errors and messages
    document.querySelectorAll('.input-error').forEach((el) => el.classList.remove('input-error'));
    document.querySelectorAll('.field-error').forEach((el) => (el.textContent = ''));
    document.querySelectorAll('.form-message').forEach((el) => {
      el.textContent = '';
      el.classList.remove('error', 'success');
    });

    if (target === 'register') {
      loginForm.classList.remove('is-active');
      registerForm.classList.add('is-active');

      document.title = 'Stitching | Atelier Register';

      if (updateHistory && !window.location.pathname.endsWith('register.php')) {
        window.history.replaceState({ form: 'register' }, '', 'register.php');
      }
    } else {
      registerForm.classList.remove('is-active');
      loginForm.classList.add('is-active');

      document.title = 'Stitching | Atelier Login';

      if (updateHistory && !window.location.pathname.endsWith('login.php')) {
        window.history.replaceState({ form: 'login' }, '', 'login.php');
      }
    }
  };

  // Bind click on all switch triggers (tabs and bottom links)
  document.querySelectorAll('[data-switch]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      const target = btn.getAttribute('data-switch');
      switchAuthForm(target);
    });
  });

  // Handle browser back / forward navigation
  window.addEventListener('popstate', () => {
    if (window.location.pathname.endsWith('register.php') || window.location.hash === '#register') {
      switchAuthForm('register', false);
    } else {
      switchAuthForm('login', false);
    }
  });

  // Initial form activation based on current page URL
  if (window.location.pathname.endsWith('register.php') || window.location.hash === '#register') {
    switchAuthForm('register', false);
  } else {
    switchAuthForm('login', false);
  }

  // VALIDATION & SUBMISSION
  const forms = document.querySelectorAll('.auth-form');

  const showError = (input, message) => {
    const container = input.closest('.field-group') || input.closest('label') || input.parentElement;
    const errorText = container?.querySelector('.field-error');
    const wrapper = input.closest('.input-wrapper') || input;
    wrapper.classList.add('input-error');
    input.setAttribute('aria-invalid', 'true');
    if (errorText) {
      errorText.textContent = message;
    }
  };

  const clearError = (input) => {
    const container = input.closest('.field-group') || input.closest('label') || input.parentElement;
    const errorText = container?.querySelector('.field-error');
    const wrapper = input.closest('.input-wrapper') || input;
    wrapper.classList.remove('input-error');
    input.setAttribute('aria-invalid', 'false');
    if (errorText) {
      errorText.textContent = '';
    }
  };

  const showFormMessage = (form, type, message) => {
    const messageBox = form.querySelector('.form-message');
    if (!messageBox) return;
    messageBox.textContent = message;
    messageBox.classList.remove('error', 'success');
    if (type && message) {
      messageBox.classList.add(type);
    }
  };

  const validateUsername = (username) => /^[A-Za-z][A-Za-z0-9]{5,19}$/.test(username);

  forms.forEach((form) => {
    const inputs = form.querySelectorAll('input');

    inputs.forEach((input) => {
      input.addEventListener('input', () => clearError(input));
      input.addEventListener('blur', () => {
        if (!input.value.trim()) {
          showError(input, 'This field is required.');
          return;
        }

        if (input.name === 'username' && !validateUsername(input.value.trim())) {
          showError(input, 'Username must be 6–20 characters, start with a letter, and use letters and numbers only.');
          return;
        }

        clearError(input);
      });
    });

    form.addEventListener('submit', (event) => {
      let isValid = true;
      showFormMessage(form, '', '');

      inputs.forEach((input) => {
        if (!input.required) return;

        if (!input.value.trim()) {
          showError(input, 'This field is required.');
          isValid = false;
          return;
        }

        if (input.name === 'username' && !validateUsername(input.value.trim())) {
          showError(input, 'Username must be 6–20 characters, start with a letter, and use letters and numbers only.');
          isValid = false;
          return;
        }

      });

      const password = form.querySelector('#register-password');
      const confirmPassword = form.querySelector('#register-confirm-password');
      if (password && confirmPassword && form.contains(password) && form.contains(confirmPassword)) {
        if (password.value.trim() !== confirmPassword.value.trim()) {
          showError(confirmPassword, 'Passwords do not match.');
          isValid = false;
        }
      }

      if (!isValid) {
        event.preventDefault();
        showFormMessage(form, 'error', 'Please correct the highlighted fields and try again.');
        const box = form.closest('.auth-box');
        if (box) {
          box.classList.remove('shake');
          void box.offsetWidth;
          box.classList.add('shake');
        }
        return;
      }

      const button = form.querySelector('button[type="submit"]');
      if (button) {
        button.classList.add('is-loading');
        button.setAttribute('aria-busy', 'true');
      }
    });
  });
});
