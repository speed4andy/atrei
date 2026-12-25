import type { TFunction } from "i18next";

import { ApiError } from "./api";

/** Turn an unknown thrown value into a user-facing, localized message. */
export function errorText(error: unknown, t: TFunction, fallbackKey: string): string {
  if (error instanceof ApiError) {
    if (error.status === 0) {
      return t("errors.network");
    }
    return error.message || t(fallbackKey);
  }
  return t(fallbackKey);
}
