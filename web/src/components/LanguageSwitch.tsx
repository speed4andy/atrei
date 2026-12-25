import { useTranslation } from "react-i18next";

export function LanguageSwitch() {
  const { i18n, t } = useTranslation();
  const current = i18n.resolvedLanguage?.toLowerCase().startsWith("cs") ? "cs" : "en";
  return (
    <div className="lang-switch" role="group" aria-label={t("nav.language")}>
      <button
        type="button"
        className={current === "cs" ? "active" : ""}
        aria-pressed={current === "cs"}
        onClick={() => void i18n.changeLanguage("cs")}
      >
        CS
      </button>
      <button
        type="button"
        className={current === "en" ? "active" : ""}
        aria-pressed={current === "en"}
        onClick={() => void i18n.changeLanguage("en")}
      >
        EN
      </button>
    </div>
  );
}
