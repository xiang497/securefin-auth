const byId = (id) => document.getElementById(id);
const form = byId('credentials');
const password = byId('password');
const confirmation = byId('confirmation');
const confirmationError = byId('confirmation-error');
const status = byId('status');
let registering = false;
let account;

function message(text, error = false) {
  status.textContent = text;
  status.dataset.error = String(error);
  status.hidden = !text;
}

function passwordVisibility(field, button, label) {
  function setVisible(visible) {
    field.type = visible ? 'text' : 'password';
    button.textContent = (visible ? 'Hide ' : 'Show ') + label;
  }
  button.onclick = () => setVisible(field.type === 'password');
  return () => setVisible(false);
}

const hidePassword = passwordVisibility(password, byId('show-password'), 'password');
const hideConfirmation = passwordVisibility(confirmation, byId('show-confirmation'), 'confirmation');

function setConfirmationError(text = '') {
  confirmationError.textContent = text;
  confirmationError.hidden = !text;
  confirmation.setAttribute('aria-invalid', String(Boolean(text)));
}

function clearPasswords() {
  password.value = '';
  confirmation.value = '';
  hidePassword();
  hideConfirmation();
  setConfirmationError();
}

password.addEventListener('input', () => setConfirmationError());
confirmation.addEventListener('input', () => setConfirmationError());

function setMode(value) {
  registering = value;
  byId('sign-in').querySelector('h1').textContent = value ? 'Create your account' : 'Sign in to SecureFin';
  byId('submit').textContent = value ? 'Create account' : 'Sign in';
  byId('switch-mode').textContent = value ? 'Back to sign in' : 'Create a customer account';
  password.autocomplete = value ? 'new-password' : 'current-password';
  password.minLength = value ? 15 : 1;
  password.placeholder = value ? 'At least 15 characters' : '';
  byId('confirmation-fields').hidden = !value;
  confirmation.disabled = !value;
  confirmation.required = value;
  clearPasswords();
}

function showAccount(value) {
  account = value;
  byId('sign-in').hidden = Boolean(value);
  byId('account').hidden = !value;
  byId('role').textContent = value?.role ?? '';
  byId('account-id').textContent = value?.accountId ?? '';
  byId('customer-access').hidden = value?.role !== 'customer';
}

async function api(path, method = 'GET', body) {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    ...(body && { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  });
  const data = response.status === 204 ? null : await response.json();
  return { response, data };
}

async function guarded(button, action) {
  button.disabled = true;
  message('');
  try {
    await action();
  } catch {
    message('Could not reach SecureFin. Try again.', true);
  } finally {
    button.disabled = false;
  }
}

async function checkSession() {
  const { response, data } = await api('/me');
  showAccount(response.ok ? data : null);
  return response.ok;
}

byId('switch-mode').onclick = () => {
  message('');
  setMode(!registering);
};

form.onsubmit = (event) => {
  event.preventDefault();
  if (registering && password.value !== confirmation.value) {
    message('');
    setConfirmationError('Passphrases do not match.');
    confirmation.focus();
    return;
  }
  void guarded(byId('submit'), async () => {
    const isRegistration = registering;
    const details = { email: byId('email').value, password: password.value };
    clearPasswords();
    const { response, data } = await api(isRegistration ? '/register' : '/login', 'POST', details);
    if (!response.ok) {
      message(response.status + ' · ' + data.error, true);
      return;
    }
    if (isRegistration) {
      setMode(false);
      message('Registration request processed. Sign in with your credentials.');
    } else if (await checkSession()) {
      message('Signed in.');
    } else {
      message('The session could not be established.', true);
    }
  });
};

function access(button, path) {
  void guarded(button, async () => {
    const { response, data } = await api(path);
    if (response.status === 401) showAccount(null);
    message(response.status + ' · ' + (response.ok ? 'Access allowed' : data.error), !response.ok);
  });
}

byId('customer-access').onclick = (event) => {
  access(event.currentTarget, '/accounts/' + encodeURIComponent(account.accountId));
};

byId('admin-access').onclick = (event) => access(event.currentTarget, '/admin');

byId('logout').onclick = (event) => {
  void guarded(event.currentTarget, async () => {
    const { response, data } = await api('/logout', 'POST');
    if (response.status === 204 || response.status === 401) {
      showAccount(null);
      message(response.status === 204 ? 'Signed out.' : 'Your session has expired.');
    } else {
      message(response.status + ' · ' + data.error, true);
    }
  });
};

checkSession().catch(() => message('Could not check your session. Reload to try again.', true));
