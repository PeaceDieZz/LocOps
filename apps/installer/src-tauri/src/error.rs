//! Structured error types for the LocOps Installer & Uninstaller.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerErrorCode {
    Validation,
    Integrity,
    Io,
    ElevationCancelled,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerError {
    pub code: InstallerErrorCode,
    pub message: String,
}

impl InstallerError {
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self {
            code: InstallerErrorCode::Validation,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn integrity(message: impl Into<String>) -> Self {
        Self {
            code: InstallerErrorCode::Integrity,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn io(message: impl Into<String>) -> Self {
        Self {
            code: InstallerErrorCode::Io,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            code: InstallerErrorCode::ElevationCancelled,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn system(message: impl Into<String>) -> Self {
        Self {
            code: InstallerErrorCode::System,
            message: message.into(),
        }
    }
}

impl fmt::Display for InstallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for InstallerError {}

pub type InstallerResult<T> = Result<T, InstallerError>;

/// Localizes installer backend diagnostics cleanly while preserving dynamic paths/codes
/// and keeping canonical English error strings untouched when `lang != "ru"`.
#[must_use]
pub fn localize_error_message(lang: &str, raw: &str) -> String {
    if lang != "ru" {
        return raw.to_string();
    }
    let trimmed = raw.trim();

    if let Some(path) = extract_quoted_arg(
        trimmed,
        "Directory '",
        "' does not look like a LocOps installation",
    ) {
        return format!(
            "Каталог «{path}» не похож на установленную копию LocOps (не найден locops-desktop.exe или uninstall.exe)."
        );
    }
    if let Some(path) = extract_quoted_arg(
        trimmed,
        "Failed constructing protected program directory SDDL",
        "",
    ) {
        let suffix = path.trim();
        return if suffix.is_empty() {
            "Не удалось сформировать защищённый список прав (SDDL) для каталога программы."
                .to_string()
        } else {
            format!("Не удалось сформировать защищённый список прав (SDDL) для каталога программы {suffix}.")
        };
    }
    if let Some(path) = extract_quoted_arg(
        trimmed,
        "Failed applying administrator-protected ACL on '",
        "'",
    ) {
        return format!("Не удалось применить права администратора для каталога «{path}».");
    }
    if let Some(path) = extract_quoted_arg(trimmed, "Failed creating protected directory '", "'") {
        return format!("Не удалось создать защищённый каталог «{path}». Проверьте права доступа.");
    }
    if let Some(path) = extract_quoted_arg(
        trimmed,
        "Refusing symlink or junction reparse point at '",
        "'",
    ) {
        return format!(
            "Запрещено использование символической ссылки или точки соединения в пути «{path}»."
        );
    }
    if let Some(path) = extract_quoted_arg(trimmed, "Cannot replace file '", "'") {
        return format!(
            "Не удалось заменить файл «{path}» — возможно, он ещё занят работающим процессом."
        );
    }
    if let Some(path) = extract_quoted_arg(trimmed, "Timed out trying to remove '", "'") {
        return format!("Истекло время ожидания при удалении файла «{path}». Закройте использующие его программы.");
    }
    if let Some(path) = extract_quoted_arg(trimmed, "Failed removing '", "'") {
        return format!("Не удалось удалить «{path}». Проверьте права и запущенные процессы.");
    }
    if let Some(path) = extract_quoted_arg(trimmed, "Application binary not found at '", "'") {
        return format!("Исполняемый файл LocOps не найден по пути «{path}».");
    }

    if trimmed == "Installation directory cannot be empty" {
        return "Укажите каталог установки.".to_string();
    }
    if trimmed.contains("exceeds 240 characters") {
        return "Путь установки недопустим или превышает 240 символов.".to_string();
    }
    if trimmed.contains("UNC/network") {
        return "Сетевые (UNC) и системные пути устройств не поддерживаются для установки."
            .to_string();
    }
    if trimmed.contains("alternate data streams") {
        return "Путь установки не должен содержать двоеточий и альтернативных потоков NTFS."
            .to_string();
    }
    if trimmed.contains("must be an absolute path without '..'") {
        return "Путь установки должен быть абсолютным и не содержать сегментов «..».".to_string();
    }
    if trimmed.contains("drive root") {
        return "Нельзя устанавливать программу прямо в корень диска.".to_string();
    }
    if trimmed.contains("system root directory") {
        return "Выберите отдельную подпапку для LocOps вместо корневого системного каталога."
            .to_string();
    }
    if trimmed.contains("Windows system or temporary directory") {
        return "Нельзя устанавливать LocOps в системную или временную папку Windows.".to_string();
    }
    if trimmed.contains("without bundled Caddy") {
        return "Нельзя установить службу Windows locops-caddy без встроенного Caddy.".to_string();
    }
    if trimmed.contains("requires All Users scope") {
        return "Системная служба locops-caddy доступна только при установке «Для всех пользователей».".to_string();
    }
    if trimmed.contains("C:\\Users subdirectory") {
        return "Установку «Для всех пользователей» нельзя размещать в подпапке C:\\Users."
            .to_string();
    }
    if trimmed.contains("permits non-administrator write/rename/delete access")
        || trimmed.contains("lacks an explicit DACL")
    {
        return "Невозможно установить службу Windows locops-caddy в выбранный каталог: родительская папка разрешает изменение или удаление обычным пользователям. Выберите Program Files или другой каталог только для администраторов.".to_string();
    }
    if trimmed.contains("Uninstall directory does not match")
        || trimmed.contains("No verified installation directory is pinned")
    {
        return "Не удалось подтвердить путь удаляемой копии приложения.".to_string();
    }
    if trimmed.contains("UAC elevation was cancelled") {
        return "Запрос прав администратора (UAC) был отменён пользователем.".to_string();
    }
    if trimmed.contains("Failed launching elevated installer worker") {
        return format!("Не удалось запустить процесс с правами администратора ({trimmed}).");
    }
    if trimmed.contains("Elevated worker exited with status code") {
        return format!("Процесс с правами администратора завершился с ошибкой ({trimmed}).");
    }
    if trimmed == "Elevated installation failed" {
        return "Ошибка установки с правами администратора.".to_string();
    }
    if trimmed == "Elevated uninstallation failed" {
        return "Ошибка удаления с правами администратора.".to_string();
    }
    if trimmed.contains("Service Control Manager") {
        return "Не удалось подключиться к диспетчеру служб Windows (SCM).".to_string();
    }
    if trimmed.contains("locops-caddy") {
        return format!("Ошибка при работе со службой Windows locops-caddy: {trimmed}");
    }
    if trimmed.contains("SHA-256 verification failed")
        || trimmed.contains("Payload manifest")
        || trimmed.contains("Invalid payload archive")
        || trimmed.contains("Corrupt installer payload")
        || trimmed.contains("does not contain a payload")
    {
        return format!("Ошибка проверки целостности установочного пакета: {trimmed}");
    }
    if trimmed == "Another operation is already running" {
        return "Другая операция установки или удаления уже выполняется.".to_string();
    }
    if trimmed.contains("does not match verified installation target")
        || trimmed.contains("No completed installation directory is pinned")
    {
        return "Не удалось проверить путь запуска установленного приложения.".to_string();
    }

    if trimmed.contains("Registry verification failed after writing Uninstall metadata") {
        return format!(
            "Не удалось подтвердить запись сведений об установке в реестре Windows ({trimmed})."
        );
    }
    if trimmed.contains("Failed writing Uninstall registry key")
        || trimmed.contains("Failed writing LocOps registry metadata")
        || trimmed.contains("Failed writing registry")
    {
        return format!("Не удалось записать сведения об установке в реестр Windows ({trimmed}).");
    }

    raw.to_string()
}

fn extract_quoted_arg<'a>(text: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(prefix)?;
    if suffix.is_empty() {
        return Some(rest);
    }
    rest.strip_suffix(suffix)
}

#[cfg(test)]
mod tests {
    use super::localize_error_message;

    #[test]
    fn localize_error_message_keeps_english_and_translates_key_russian_errors() {
        let sddl_err = "Failed constructing protected program directory SDDL (code 1337)";
        assert_eq!(localize_error_message("en", sddl_err), sddl_err);
        let ru_sddl = localize_error_message("ru", sddl_err);
        assert!(ru_sddl.contains("SDDL"));
        assert!(ru_sddl.contains("(code 1337)"));

        let uninst_err =
            "Directory 'C:\\Program Files\\LocOps' does not look like a LocOps installation";
        let ru_uninst = localize_error_message("ru", uninst_err);
        assert!(ru_uninst.contains("C:\\Program Files\\LocOps"));
        assert!(ru_uninst.contains("не похож на установленную копию LocOps"));

        let uac_err = "UAC elevation was cancelled by the user.";
        assert!(localize_error_message("ru", uac_err).contains("UAC"));

        let path_err = "Cannot install inside a Windows system or temporary directory";
        assert!(localize_error_message("ru", path_err).contains("временную папку Windows"));
    }
}
