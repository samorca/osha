import { apiGet, apiPut } from "@/services/api/client";

export type SettingsNamespace = "general" | "organization";

export interface SettingsDocument<T> {
  namespace: SettingsNamespace;
  version: number;
  settings: T;
  tenantId?: string;
  organizationId?: string;
}

interface ApiSettingsDocument {
  namespace: SettingsNamespace;
  version: number;
  settings: unknown;
  tenant_id?: string;
  organization_id?: string;
}

const emailFields = new Set([
  "email",
  "escalationEmail",
  "securityContactEmail",
  "supportEmail",
]);

function mapKeys(
  value: unknown,
  convertKey: (key: string) => string,
): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => mapKeys(item, convertKey));
  }
  if (typeof value !== "object" || value === null) {
    return value;
  }

  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      convertKey(key),
      mapKeys(item, convertKey),
    ]),
  );
}

function normalizeOptionalEmails(
  value: unknown,
  emptyAsNull: boolean,
): unknown {
  if (Array.isArray(value)) {
    return value.map((item) =>
      normalizeOptionalEmails(item, emptyAsNull),
    );
  }
  if (typeof value !== "object" || value === null) {
    return value;
  }

  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      emailFields.has(key) &&
      emptyAsNull &&
      typeof item === "string" &&
      item.trim() === ""
        ? null
        : emailFields.has(key) && !emptyAsNull && item === null
          ? ""
          : normalizeOptionalEmails(item, emptyAsNull),
    ]),
  );
}

function camelCase(key: string): string {
  return key.replace(/_([a-z])/g, (_, letter: string) =>
    letter.toUpperCase(),
  );
}

function snakeCase(key: string): string {
  return key.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
}

function decodeDocument<T>(
  response: ApiSettingsDocument,
): SettingsDocument<T> {
  const document = mapKeys(response, camelCase) as {
    namespace: SettingsNamespace;
    version: number;
    settings: unknown;
    tenantId?: string;
    organizationId?: string;
  };
  return {
    ...document,
    settings: normalizeOptionalEmails(
      document.settings,
      false,
    ) as T,
  };
}

export async function getSettingsDocument<T extends object>(
  namespace: SettingsNamespace,
): Promise<SettingsDocument<T>> {
  const response = await apiGet<ApiSettingsDocument>(
    `/api/v1/settings/${namespace}`,
  );
  return decodeDocument<T>(response);
}

export async function updateSettingsDocument<T extends object>(
  namespace: SettingsNamespace,
  expectedVersion: number,
  settings: T,
): Promise<SettingsDocument<T>> {
  const editableSettings = Object.fromEntries(
    Object.entries(settings).filter(
      ([key]) =>
        key !== "version" &&
        key !== "tenantId" &&
        key !== "organizationId",
    ),
  );
  const response = await apiPut<ApiSettingsDocument>(
    `/api/v1/settings/${namespace}`,
    {
      expected_version: expectedVersion,
      settings: mapKeys(
        normalizeOptionalEmails(editableSettings, true),
        snakeCase,
      ),
    },
    {
      "If-Match": `"${expectedVersion}"`,
    },
  );
  return decodeDocument<T>(response);
}
