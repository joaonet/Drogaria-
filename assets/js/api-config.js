'use strict';

const SESSION_TOKEN_STORAGE_KEY = 'dm_management_session_token';
const isLocalHost = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
window.API_BASE_URL = isLocalHost ? '' : 'https://sa02-ws-ti-22.tail6d898e.ts.net';

window.getSessionToken = () => {
    try {
        return window.sessionStorage.getItem(SESSION_TOKEN_STORAGE_KEY) || '';
    } catch {
        return '';
    }
};

window.setSessionToken = token => {
    try {
        if (token) window.sessionStorage.setItem(SESSION_TOKEN_STORAGE_KEY, token);
        else window.sessionStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
    } catch {
        // Ignore storage errors in restricted browsing modes.
    }
};

window.clearSessionToken = () => window.setSessionToken('');

window.apiFetch = (path, options = {}) => {
    const baseUrl = String(window.API_BASE_URL || '').replace(/\/+$/, '');
    const headers = new Headers(options.headers || {});
    const token = window.getSessionToken();
    if (token && !headers.has('Authorization')) {
        headers.set('Authorization', `Bearer ${token}`);
    }
    return fetch(`${baseUrl}${path}`, { ...options, headers, credentials: 'include' });
};
