'use strict';

(() => {
    const authView = document.getElementById('authView');
    const managementApp = document.getElementById('managementApp');
    const authMessage = document.getElementById('authMessage');
    const loginForm = document.getElementById('loginForm');
    const recoveryForm = document.getElementById('recoveryForm');
    const resetForm = document.getElementById('resetForm');
    const authForms = [loginForm, recoveryForm, resetForm];
    const resetToken = new URLSearchParams(window.location.search).get('token');

    window.managementAuthenticated = false;

    function showAuthMessage(message, type = 'success') {
        authMessage.textContent = message;
        authMessage.className = `mt-4 rounded-md p-3 text-sm ${
            type === 'error' ? 'bg-red-50 text-red-800' : 'bg-emerald-50 text-emerald-800'
        }`;
    }

    function showForm(form) {
        authForms.forEach(item => item.classList.toggle('hidden', item !== form));
        authMessage.classList.add('hidden');
    }

    document.querySelectorAll('.password-visibility-toggle').forEach(button => {
        button.addEventListener('click', () => {
            const input = document.getElementById(button.dataset.passwordTarget);
            const isVisible = input.type === 'text';
            input.type = isVisible ? 'password' : 'text';
            button.setAttribute('aria-label', isVisible ? 'Mostrar senha' : 'Ocultar senha');
            button.innerHTML = `<i class="fa-solid ${isVisible ? 'fa-eye' : 'fa-eye-slash'}" aria-hidden="true"></i>`;
        });
    });

    function showLogin() {
        window.managementAuthenticated = false;
        managementApp.classList.add('hidden');
        authView.classList.remove('hidden');
        document.getElementById('authTitle').textContent = 'Acesso à Gestão';
        document.getElementById('dashTableBody').replaceChildren();
        ['dashTotalCount', 'dashAnalysisCount', 'dashDoneCount', 'dashArchivedCount'].forEach(id => {
            document.getElementById(id).textContent = '0';
        });
        const reportDialog = document.getElementById('reportDialog');
        if (reportDialog.open) reportDialog.close();
        showForm(loginForm);
    }

    function unlockManagement(username, role) {
        window.managementAuthenticated = true;
        authView.classList.add('hidden');
        managementApp.classList.remove('hidden');
        document.getElementById('authTitle').textContent = `Olá, ${username}`;
        document.querySelector('#managementApp header h1').textContent = 'Painel de Gestão';
        document.getElementById('dashTableBody').replaceChildren();
        window.renderManagementReports();
        if (typeof window.loadManagerAdministration === 'function') window.loadManagerAdministration(role);
    }

    window.showAuthMessage = showAuthMessage;
    window.lockManagement = showLogin;
    window.renderManagementReports = () => {
        if (window.managementAuthenticated && typeof window.renderReports === 'function') window.renderReports();
    };

    if (resetToken) {
        showForm(resetForm);
    } else {
        showForm(loginForm);
        fetch('/api/auth/session', { cache: 'no-store' })
            .then(async response => {
                if (response.ok) {
                    const session = await response.json();
                    unlockManagement(session.username, session.role);
                } else {
                    showLogin();
                }
            })
            .catch(() => showLogin());
    }

    document.getElementById('showRecovery').addEventListener('click', () => showForm(recoveryForm));
    document.getElementById('backToLogin').addEventListener('click', () => showForm(loginForm));
    document.getElementById('recoveryChannel').addEventListener('change', event => {
        const contact = document.getElementById('recoveryContact');
        contact.placeholder = event.target.value === 'sms' ? '+55 61 99999-9999' : 'gestor@empresa.com.br';
        contact.type = event.target.value === 'sms' ? 'tel' : 'email';
        contact.autocomplete = event.target.value === 'sms' ? 'tel' : 'email';
    });

    loginForm.addEventListener('submit', async event => {
        event.preventDefault();
        const submitButton = loginForm.querySelector('button[type="submit"]');
        submitButton.disabled = true;
        try {
            const response = await fetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    identity: document.getElementById('loginIdentity').value,
                    password: document.getElementById('loginPassword').value
                })
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || 'Não foi possível entrar.');
            loginForm.reset();
            showAuthMessage('Acesso autorizado.', 'success');
            unlockManagement(result.username, result.role);
        } catch (error) {
            showAuthMessage(error.message || 'Não foi possível acessar o servidor. Tente novamente.', 'error');
        } finally {
            submitButton.disabled = false;
        }
    });

    recoveryForm.addEventListener('submit', async event => {
        event.preventDefault();
        const submitButton = recoveryForm.querySelector('button[type="submit"]');
        submitButton.disabled = true;
        try {
            const response = await fetch('/api/auth/recovery', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    channel: document.getElementById('recoveryChannel').value,
                    contact: document.getElementById('recoveryContact').value
                })
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || 'Não foi possível solicitar a recuperação.');
            recoveryForm.reset();
            showAuthMessage(result.message, 'success');
        } catch (error) {
            showAuthMessage(error.message || 'Não foi possível acessar o servidor. Tente novamente.', 'error');
        } finally {
            submitButton.disabled = false;
        }
    });

    resetForm.addEventListener('submit', async event => {
        event.preventDefault();
        const password = document.getElementById('newPassword').value;
        if (password !== document.getElementById('confirmPassword').value) {
            showAuthMessage('As senhas não coincidem.', 'error');
            return;
        }

        const submitButton = resetForm.querySelector('button[type="submit"]');
        submitButton.disabled = true;
        try {
            const response = await fetch('/api/auth/reset', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ token: resetToken, password })
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || 'Não foi possível redefinir a senha.');
            history.replaceState(null, '', window.location.pathname);
            resetForm.reset();
            showForm(loginForm);
            showAuthMessage(result.message, 'success');
        } catch (error) {
            showAuthMessage(error.message || 'Não foi possível acessar o servidor. Tente novamente.', 'error');
        } finally {
            submitButton.disabled = false;
        }
    });

    document.getElementById('logoutButton').addEventListener('click', async () => {
        try {
            const response = await fetch('/api/auth/logout', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '{}'
            });
            if (!response.ok) throw new Error('Não foi possível encerrar a sessão.');
            showLogin();
        } catch (error) {
            showAuthMessage(error.message || 'Não foi possível acessar o servidor. Tente novamente.', 'error');
        }
    });

})();
