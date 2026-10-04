import axios from 'axios';

// Base URL falls back to empty string to use Vite proxy in dev, or VITE_API_URL if configured
const baseURL = import.meta.env.VITE_API_URL || '';

export const apiClient = axios.create({
  baseURL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000,
});
