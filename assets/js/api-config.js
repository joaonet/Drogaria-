'use strict';

const isLocalHost = ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
window.API_BASE_URL = isLocalHost ? '' : 'https://api.drogamarys.com.br';
window.apiFetch = (path, options = {}) => {
    const baseUrl = String(window.API_BASE_URL || '').replace(/\/+$/, '');
    return fetch(`${baseUrl}${path}`, { ...options, credentials: 'include' });
};
