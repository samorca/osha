const configuredApiBaseUrl =
  import.meta.env.VITE_OSHA_API_BASE_URL?.trim() ?? "";

export const API_BASE_URL = configuredApiBaseUrl.replace(/\/+$/, "");