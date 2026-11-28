document.addEventListener('DOMContentLoaded', () => {
  const usernameInput = document.getElementById('username');
  const usernameStatus = document.getElementById('username-status');
  if (usernameInput && usernameStatus) {
    let usernameTimer = null;
    usernameInput.addEventListener('input', () => {
      clearTimeout(usernameTimer);
      usernameStatus.textContent = '';
      usernameTimer = setTimeout(() => {
        const username = usernameInput.value.trim();
        if (!username) return;
        fetch('username_check.php?username=' + encodeURIComponent(username), { credentials: 'same-origin', cache: 'no-store' })
          .then((response) => response.json())
          .then((result) => {
            if (result.available === true) usernameStatus.textContent = 'Username is available.';
            if (result.available === false) usernameStatus.textContent = 'That username is already taken.';
          })
          .catch(() => {});
      }, 300);
    });
  }

  if (window.location.pathname.endsWith('/admin_dashboard.php')) {
    window.setInterval(() => {
      fetch('dashboard_api.php', { credentials: 'same-origin', cache: 'no-store' })
        .then((response) => response.ok ? response.json() : null)
        .then((payload) => {
          if (!payload || payload.ok === false) {
            window.location.href = 'login.php';
          } else {
            window.location.reload();
          }
        })
        .catch(() => {});
    }, 60000);
  }
  document.querySelectorAll('.captcha-refresh').forEach((button) => {
    button.addEventListener('click', () => {
      const row = button.closest('.captcha-row');
      const image = row ? row.querySelector('.captcha-img') : null;
      const input = row ? row.querySelector('input[name="captcha"]') : null;
      if (image) {
        image.src = 'captcha.php?' + Date.now();
      }
      if (input) {
        input.value = '';
        input.focus();
      }
    });
  });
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

  document.querySelectorAll('.js-countdown').forEach((el) => {
    let left = parseInt(el.getAttribute('data-seconds') || el.textContent, 10) || 0;
    const reload = el.getAttribute('data-reload');
    const refresh = el.getAttribute('data-refresh') === '1';
    const tick = () => {
      if (left <= 0) {
        return;
      }
      left -= 1;
      el.textContent = String(Math.max(0, left));
      if (left <= 0) {
        if (reload) {
          window.location.href = reload;
        } else if (refresh) {
          window.location.reload();
        }
      }
    };
    setInterval(tick, 1000);
  });

  const idleLeft = parseInt(document.body.getAttribute('data-idle-left') || '0', 10);
  if (idleLeft > 0) {
    const warnAt = Math.max(0, idleLeft - 60);
    setTimeout(() => {
      const note = document.createElement('div');
      note.className = 'idle-banner';
      note.textContent = 'Your session will expire in 1 minute due to inactivity.';
      document.body.appendChild(note);
    }, warnAt * 1000);
  }

  const registerForm = document.getElementById('register-form');
  if (registerForm) {
    const showRegisterFieldError = (input, message) => {
      if (!input) return;
      input.setCustomValidity(message);
      const group = input.closest('.field-group');
      const wrapper = input.closest('.input-wrapper');
      let error = group ? group.querySelector('.field-error') : null;
      if (!error && group) {
        error = document.createElement('small');
        error.className = 'field-error';
        error.id = (input.name || input.id) + '-error';
        group.appendChild(error);
      }
      if (wrapper) {
        wrapper.classList.toggle('input-error', Boolean(message));
      }
      input.setAttribute('aria-invalid', message ? 'true' : 'false');
      if (error) {
        error.textContent = message;
      }
    };

    const validateRegisterField = (input, touched = false) => {
      if (!input) return '';
      const name = input.name;
      const value = input.value.trim();
      let message = '';

      if (name === 'id_number') {
        message = /^\d{4}-\d{4}$/.test(value) ? '' : 'ID Number must follow the format xxxx-xxxx.';
      } else if (['first_name', 'middle_name', 'family_name', 'name_extension'].includes(name)) {
        const required = name === 'first_name' || name === 'family_name';
        if (!value && !required) {
          message = '';
        } else if (!value) {
          message = 'This field is required.';
        } else {
          const validName = /^[A-Za-zÑñ]+(?: [A-Za-zÑñ]+)*$/.test(value) &&
            value.length >= 2 && value.length <= 50 &&
            value !== value.toUpperCase() &&
            !/(.)\1\1/i.test(value) &&
            value.replace(/\b\w/g, (letter) => letter.toUpperCase()) === value;
          message = validName ? '' : 'Use letters, Title Case, no double spaces, and no three identical consecutive letters.';
        }
      } else if (name === 'birthdate') {
        if (!value) {
          message = touched ? 'Birthdate is required.' : '';
        } else {
          const birth = new Date(value + 'T00:00:00');
          const today = new Date();
          let age = today.getFullYear() - birth.getFullYear();
          const monthDiff = today.getMonth() - birth.getMonth();
          if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birth.getDate())) age -= 1;
          message = birth > today ? 'Birthdate must not be in the future.' : (age < 18 ? 'You must be at least 18 years old.' : '');
        }
      } else if (name === 'purok') {
        message = /^[A-Za-z0-9 ]+$/.test(value) &&
          value.length >= 3 && value.length <= 50 &&
          !/\s{2,}/.test(value)
          ? '' : 'Purok / Street must be 3 to 50 letters, digits, and single spaces.';
      } else if (['barangay', 'municipality', 'province', 'country'].includes(name)) {
        message = /^[A-Za-zÑñ]+(?: [A-Za-zÑñ]+)*$/.test(value) &&
          value.length >= 2 && value.length <= 50 &&
          value.replace(/\b\w/g, (letter) => letter.toUpperCase()) === value
          ? '' : 'Use letters and single spaces in Title Case.';
      } else if (name === 'zip_code') {
        message = /^\d{4}$/.test(value) ? '' : 'ZIP Code must be exactly 4 digits.';
      } else if (name === 'email') {
        message = value !== '' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 100
          ? '' : 'Enter a valid email address without spaces.';
      } else if (name === 'username') {
        message = /^[A-Za-z][A-Za-z0-9]{5,19}$/.test(value)
          ? '' : 'Username must be 6–20 characters, start with a letter, and use letters and numbers only.';
      } else if (name === 'password') {
        if (!value) {
          message = touched ? 'Password is required.' : '';
        } else if (value.length < 8 || value.length > 64) {
          message = 'Password must be 8 to 64 characters.';
        } else if (strengthValue(value) === 'Weak') {
          message = 'Weak passwords cannot be submitted.';
        }
      } else if (name === 'confirm_password') {
        const password = registerForm.querySelector('[name="password"]');
        message = value && password && value === password.value ? '' : 'Re-enter Password must match.';
      } else if (name === 'contact_number') {
        message = /^09\d{9}$/.test(value) ? '' : 'Contact number must be an 11-digit PH mobile number starting with 09.';
      } else if (name === 'specialization') {
        message = value ? '' : 'Select a specialization.';
      } else if (name === 'date_joined') {
        if (!value) {
          message = touched ? 'Date joined is required.' : '';
        } else {
          const joined = new Date(value + 'T00:00:00');
          message = joined > new Date() ? 'Date joined must not be in the future.' : '';
        }
      } else if (name === 'fabric_notes') {
        message = value.length >= 3 ? '' : 'Please describe preferred fabrics or notes.';
      } else if (/^a[1-3]$/.test(name)) {
        message = value.length >= 2 && value.length <= 50 &&
          /^[A-Za-zÑñ ]+$/.test(value) && !/\s{2,}/.test(value)
          ? '' : 'Answers must be 2 to 50 letters and spaces only with no double spaces.';
      } else if (name === 'captcha') {
        message = value ? '' : 'CAPTCHA is required.';
      } else if (name === 'consent') {
        message = input.checked ? '' : 'You must agree to the Privacy Notice to continue.';
      }

      showRegisterFieldError(input, message);
      return message;
    };

    registerForm.querySelectorAll('input, select').forEach((input) => {
      const validateNow = () => validateRegisterField(input, false);
      input.addEventListener('input', validateNow);
      input.addEventListener('change', validateNow);
      input.addEventListener('blur', () => validateRegisterField(input, true));
    });

    ['q1', 'q2', 'q3'].forEach((name) => {
      const select = registerForm.querySelector('[name="' + name + '"]');
      if (!select) return;
      const validateQuestions = () => {
        const values = ['q1', 'q2', 'q3'].map((questionName) =>
          registerForm.querySelector('[name="' + questionName + '"]')?.value
        );
        const duplicate = values.filter(Boolean).length !== new Set(values.filter(Boolean)).size;
        ['q1', 'q2', 'q3'].forEach((questionName) => {
          const question = registerForm.querySelector('[name="' + questionName + '"]');
          showRegisterFieldError(
            question,
            !question?.value ? 'Select a question.' : (duplicate ? 'Questions must all be different.' : '')
          );
        });
      };
      select.addEventListener('change', validateQuestions);
    });

    const birthdate = registerForm.querySelector('[name="birthdate"]');
    const ageInput = registerForm.querySelector('#age');
    if (birthdate && ageInput) {
      const updateAge = () => {
        if (!birthdate.value) {
          ageInput.value = '';
          return;
        }
        const birth = new Date(birthdate.value + 'T00:00:00');
        const today = new Date();
        let age = today.getFullYear() - birth.getFullYear();
        const monthDiff = today.getMonth() - birth.getMonth();
        if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birth.getDate())) age -= 1;
        ageInput.value = Number.isInteger(age) ? String(age) : '';
      };
      birthdate.addEventListener('change', updateAge);
      updateAge();
    }

    registerForm.addEventListener('submit', (event) => {
      let valid = true;
      registerForm.querySelectorAll('input, select').forEach((input) => input.setCustomValidity(''));
      registerForm.querySelectorAll('input, select').forEach((input) => {
        const message = validateRegisterField(input, true);
        if (message) valid = false;
      });
      const setMessage = (input, message) => {
        if (!input) return;
        input.setCustomValidity(message);
        if (message) valid = false;
      };
      const idNumber = registerForm.querySelector('[name="id_number"]');
      const username = registerForm.querySelector('[name="username"]');
      const zip = registerForm.querySelector('[name="zip_code"]');
      const email = registerForm.querySelector('[name="email"]');
      const password = registerForm.querySelector('[name="password"]');
      const confirm = registerForm.querySelector('[name="confirm_password"]');

      setMessage(idNumber, /^\d{4}-\d{4}$/.test(idNumber?.value || '') ? '' : 'ID Number must follow the format xxxx-xxxx.');
      setMessage(username, /^[A-Za-z][A-Za-z0-9]{5,19}$/.test(username?.value || '') ? '' : 'Username must be 6–20 characters, start with a letter, and use letters and numbers only.');
      setMessage(zip, /^\d{4}$/.test(zip?.value || '') ? '' : 'ZIP Code must be exactly 4 digits.');
      setMessage(email, email?.value && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value) && email.value.length <= 100 ? '' : 'Enter a valid email address without spaces.');
      setMessage(confirm, password?.value === confirm?.value ? '' : 'Re-enter Password must match.');

      registerForm.querySelectorAll('[name="first_name"], [name="middle_name"], [name="family_name"], [name="name_extension"]').forEach((nameInput) => {
        const value = nameInput.value.trim();
        const required = ['first_name', 'family_name'].includes(nameInput.name);
        const validName = value === '' && !required
          ? true
          : /^[A-Za-zÑñ]+(?: [A-Za-zÑñ]+)*$/.test(value) &&
            value.length >= 2 && value.length <= 50 &&
            value !== value.toUpperCase() &&
            !/(.)\1\1/i.test(value) &&
            value.replace(/\b\w/g, (letter) => letter.toUpperCase()) === value;
        setMessage(nameInput, validName ? '' : 'Use 2–50 letters, Title Case, with no double spaces or repeated letters.');
      });

      const birthValue = birthdate?.value || '';
      if (birthValue) {
        const birth = new Date(birthValue + 'T00:00:00');
        const today = new Date();
        let age = today.getFullYear() - birth.getFullYear();
        const monthDiff = today.getMonth() - birth.getMonth();
        if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birth.getDate())) age -= 1;
        setMessage(birthdate, birth > today ? 'Birthdate must not be in the future.' : (age < 18 ? 'You must be at least 18 years old.' : ''));
      }

      const purok = registerForm.querySelector('[name="purok"]');
      setMessage(purok,
        purok?.value && purok.value.trim().length >= 3 &&
        purok.value.trim().length <= 50 &&
        /^[A-Za-z0-9 ]+$/.test(purok.value) &&
        !/\s{2,}/.test(purok.value)
          ? '' : 'Purok / Street must be 3 to 50 letters, digits, and single spaces.'
      );

      registerForm.querySelectorAll('[name="barangay"], [name="municipality"], [name="province"], [name="country"]').forEach((place) => {
        const value = place.value.trim();
        setMessage(place,
          /^[A-Za-zÑñ]+(?: [A-Za-zÑñ]+)*$/.test(value) &&
          value.length >= 2 && value.length <= 50 &&
          value.replace(/\b\w/g, (letter) => letter.toUpperCase()) === value
            ? '' : 'Use letters and spaces in Title Case.'
        );
      });

      const selectedQuestions = ['q1', 'q2', 'q3'].map((name) => registerForm.querySelector('[name="' + name + '"]')?.value);
      if (selectedQuestions.some((value) => !value) || new Set(selectedQuestions).size !== 3) {
        setMessage(registerForm.querySelector('[name="q3"]'), 'Select three different authentication questions.');
      }

      registerForm.querySelectorAll('[name^="a"]').forEach((answer) => {
        const normalized = answer.value.trim();
        setMessage(answer,
          normalized.length >= 2 &&
          normalized.length <= 50 &&
          /^[A-Za-zÑñ ]+$/.test(normalized) &&
          !/\s{2,}/.test(normalized)
            ? ''
            : 'Answers must be 2 to 50 letters-and-spaces characters with no double spaces.'
        );
      });

      if (password && strengthValue(password.value) === 'Weak') {
        setMessage(password, 'Weak passwords cannot be submitted.');
      }
      if (!valid || !registerForm.checkValidity()) {
        event.preventDefault();
        registerForm.reportValidity();
      }
    });
  }
});
