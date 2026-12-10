import axios from 'axios'

const client = axios.create({
  baseURL: '/api/v1',
  timeout: 120000,
})

client.interceptors.request.use((config) => {
  const token = localStorage.getItem('autosec_token')
  if (token) {
    config.headers = config.headers || {}
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error?.response?.status === 401) {
      localStorage.removeItem('autosec_token')
      localStorage.removeItem('autosec_user')
      if (!window.location.pathname.startsWith('/login')) {
        window.location.href = `/login?redirect=${encodeURIComponent(
          window.location.pathname + window.location.search,
        )}`
      }
    }
    const detail = error?.response?.data?.detail
    if (detail && typeof detail === 'string') {
      error.message = detail
    }
    return Promise.reject(error)
  },
)

export default client
