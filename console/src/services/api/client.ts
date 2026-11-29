import { API_BASE_URL } from "@/config/environment";
import { ApiError } from "@/services/api/errors";

interface ApiRequestOptions extends RequestInit {
  acceptedStatusCodes?: number[];
}

export async function apiGet<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<T> {
  return apiRequest<T>(path, options);
}

export async function apiPost<T>(
  path: string,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<T> {
  return apiRequest<T>(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

export async function apiPatch<T>(
  path: string,
  payload: unknown,
): Promise<T> {
  return apiRequest<T>(path, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export async function apiPut<T>(
  path: string,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<T> {
  return apiRequest<T>(path, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

export async function apiDelete<T>(
  path: string,
): Promise<T> {
  return apiRequest<T>(path, {
    method: "DELETE",
  });
}

async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<T> {
  const { acceptedStatusCodes = [], headers, ...requestOptions } = options;
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...requestOptions,
    headers: {
      Accept: "application/json",
      ...headers,
    },
  });

  let payload: unknown;
  try {
    payload = await response.json();
  } catch (error) {
    throw new ApiError(
      `OSHA API returned an invalid JSON response (${response.status}).`,
      response.status,
      undefined,
      { cause: error },
    );
  }

  if (!response.ok && !acceptedStatusCodes.includes(response.status)) {
    const body =
      typeof payload === "object" && payload !== null
        ? (payload as {
            error?: { code?: string; message?: string };
            detail?: string;
          })
        : {};
    throw new ApiError(
      body.error?.message ??
        body.detail ??
        `OSHA API request failed (${response.status}).`,
      response.status,
      body.error?.code,
    );
  }

  return payload as T;
}