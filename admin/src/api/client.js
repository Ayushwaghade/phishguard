import axios from 'axios';

const apiURL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

const client = axios.create({
  baseURL: apiURL,
});

// Request interceptor to attach x-api-key header on every request
client.interceptors.request.use(
  (config) => {
    const apiKey = localStorage.getItem('phishguard_admin_key');
    if (apiKey) {
      config.headers['x-api-key'] = apiKey;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor to handle 403 unauthorized errors
client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 403) {
      localStorage.removeItem('phishguard_admin_key');
      // Only redirect to login if we aren't already there to prevent redirect loops
      if (!window.location.pathname.endsWith('/login')) {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

export default client;
