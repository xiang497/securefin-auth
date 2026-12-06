const byId = (id) => document.getElementById(id);
const form = byId('credentials');
const password = byId('password');
const status = byId('status');
let registering = false;
let account;

function message(text, error = false) {
  status.textContent = text;
  status.dataset.error = String(error);
  status.hidden = !text;
}

function setMode(value) {
  registering = value;
  byId('sign-in').querySelector('h1').textContent = value ? 'Create your account' : 'Sign in to SecureFin';
  byId('submit').textContent = value ? 'Create account' : 'Sign in';
  byId('switch-mode').textContent = value ? 'Back to sign in' : 'Create a customer account';
  password.autocomplete = value ? 'new-password' : 'current-password';
  password.minLength = value ? 15 : 1;
  password.placeholder = value ? 'At least 15 characters' : '';
  password.value = '';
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
  void guarded(byId('submit'), async () => {
    const isRegistration = registering;
    const details = { email: byId('email').value, password: password.value };
    const { response, data } = await api(isRegistration ? '/register' : '/login', 'POST', details);
    password.value = '';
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
