import { useTranslation } from "react-i18next";

/** Returns the normalized active UI language ("cs" or "en"). */
export function useLanguage(): { language: "cs" | "en" } {
  const { i18n } = useTranslation();
  const language = i18n.resolvedLanguage?.toLowerCase().startsWith("cs") ? "cs" : "en";
  return { language };
}
