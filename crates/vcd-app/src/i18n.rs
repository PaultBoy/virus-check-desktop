//! User-interface strings, chosen from the language Windows reports for the
//! user. Known engine labels and values are translated; unrecognized technical
//! content stays in English: it is data, not interface.

use vcd_core::{EngineReport, EngineStatus, InstallStep, Severity, Summary, TimelineKind, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
}

/// `GetUserDefaultUILanguage` returns a LANGID; the low 10 bits are the
/// primary language. Only English and Spanish are shipped; anything else
/// falls back to English.
pub fn system_language() -> Lang {
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }

    let langid = unsafe { GetUserDefaultUILanguage() };
    match langid & 0x03FF {
        0x0A => Lang::Es,
        _ => Lang::En,
    }
}

pub struct Strings {
    lang: Lang,
}

impl Strings {
    pub fn system() -> Self {
        Self {
            lang: system_language(),
        }
    }

    fn pick(&self, en: &'static str, es: &'static str) -> &'static str {
        match self.lang {
            Lang::En => en,
            Lang::Es => es,
        }
    }

    pub fn scan_file(&self) -> &'static str {
        self.pick("Add files…", "Añadir archivos…")
    }

    pub fn scan_folder(&self) -> &'static str {
        self.pick("Add folder…", "Añadir carpeta…")
    }

    pub fn cancel(&self) -> &'static str {
        self.pick("Cancel", "Cancelar")
    }

    pub fn clear_list(&self) -> &'static str {
        self.pick("Clear list", "Limpiar lista")
    }

    pub fn check_updates(&self) -> &'static str {
        self.pick("Check for updates", "Buscar actualización")
    }

    pub fn update_checking(&self) -> &'static str {
        self.pick("Checking for updates…", "Buscando actualización…")
    }

    pub fn update_up_to_date(&self, version: &str) -> String {
        match self.lang {
            Lang::En => format!("Up to date (v{version})"),
            Lang::Es => format!("Actualizado (v{version})"),
        }
    }

    pub fn update_available(&self, version: &str) -> String {
        match self.lang {
            Lang::En => format!("Update available: v{version}"),
            Lang::Es => format!("Actualización disponible: v{version}"),
        }
    }

    pub fn update_prompt_title(&self) -> &'static str {
        self.pick("Update available", "Actualización disponible")
    }

    pub fn update_prompt_body(&self, current: &str, latest: &str) -> String {
        match self.lang {
            Lang::En => format!(
                "A new version is available: v{latest} (you have v{current}). Do you want to download and install the update now?"
            ),
            Lang::Es => format!(
                "Hay una nueva versión disponible: v{latest} (tienes v{current}). ¿Quieres descargar e instalar la actualización ahora?"
            ),
        }
    }

    pub fn update_prompt_accept(&self) -> &'static str {
        self.pick("Download and install", "Descargar e instalar")
    }

    pub fn update_prompt_note(&self) -> &'static str {
        self.pick(
            "The verified installer will open and restart the app.",
            "Se abrirá el instalador verificado y reiniciará la aplicación.",
        )
    }

    pub fn update_prompt_note_portable(&self) -> &'static str {
        self.pick(
            "The verified portable executable will replace the running app and restart it.",
            "El ejecutable portable verificado reemplazará a la aplicación en ejecución y la reiniciará.",
        )
    }

    pub fn update_downloading(&self) -> &'static str {
        self.pick("Downloading update…", "Descargando actualización…")
    }

    pub fn update_downloaded(&self) -> &'static str {
        self.pick("Update downloaded", "Actualización descargada")
    }

    pub fn update_failed(&self, error: &str) -> String {
        match self.lang {
            Lang::En => format!("Update error: {error}"),
            Lang::Es => format!("Error de actualización: {error}"),
        }
    }

    pub fn update_installer_opened(&self) -> &'static str {
        self.pick("The installer opened.", "Se abrió el instalador.")
    }

    pub fn row_processing(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Processing  {path}"),
            Lang::Es => format!("Procesando  {path}"),
        }
    }

    pub fn row_queued(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Queued  {path}"),
            Lang::Es => format!("En cola  {path}"),
        }
    }

    pub fn processing_file(&self, name: &str) -> String {
        match self.lang {
            Lang::En => format!("Processing {name}"),
            Lang::Es => format!("Procesando {name}"),
        }
    }

    pub fn not_scanned(&self) -> &'static str {
        self.pick(
            "not scanned (the scan stopped)",
            "no escaneado (el análisis se detuvo)",
        )
    }

    pub fn clamav_ready(&self) -> &'static str {
        self.pick("ClamAV ready", "ClamAV listo")
    }

    pub fn drop_hint(&self) -> &'static str {
        self.pick(
            "drop a file or folder anywhere",
            "arrastra un archivo o carpeta aquí",
        )
    }

    pub fn drop_here(&self) -> &'static str {
        self.pick(
            "Drop a file or a folder here",
            "Arrastra un archivo o una carpeta aquí",
        )
    }

    pub fn or_buttons(&self) -> &'static str {
        self.pick("or use the buttons above", "o usa los botones de arriba")
    }

    pub fn ready(&self) -> &'static str {
        self.pick("Ready", "Listo")
    }

    pub fn starting_engines(&self) -> &'static str {
        self.pick(
            "starting engines (the ClamAV database can take a few seconds)…",
            "iniciando motores (la base de ClamAV puede tardar unos segundos)…",
        )
    }

    pub fn scanned(&self, done: usize, total: usize) -> String {
        match self.lang {
            Lang::En => format!("scanned {done} / {total}"),
            Lang::Es => format!("escaneados {done} / {total}"),
        }
    }

    pub fn detonating(&self) -> &'static str {
        self.pick(
            "detonating in the sandbox (up to ~2 min)…",
            "detonando en el aislamiento (hasta ~2 min)…",
        )
    }

    pub fn booting_sandbox(&self) -> &'static str {
        self.pick(
            "booting the sandbox, running the sample…",
            "iniciando el aislamiento y ejecutando la muestra…",
        )
    }

    pub fn preparing_clamav(&self) -> &'static str {
        self.pick("preparing ClamAV…", "preparando ClamAV…")
    }

    pub fn local_only(&self) -> &'static str {
        self.pick(
            "local only | nothing is uploaded",
            "solo local | no se sube nada",
        )
    }

    pub fn summary(&self, summary: &Summary, elapsed_seconds: f64) -> String {
        match self.lang {
            Lang::En => format!(
                "{} files | {} malicious | {} suspicious | {} undetected | {} inconclusive | {} unknown | {} errors | {elapsed_seconds:.1} s",
                summary.files,
                summary.malicious,
                summary.suspicious,
                summary.undetected,
                summary.inconclusive,
                summary.unknown,
                summary.errors
            ),
            Lang::Es => format!(
                "{} archivos | {} maliciosos | {} sospechosos | {} no detectados | {} inconclusos | {} desconocidos | {} errores | {elapsed_seconds:.1} s",
                summary.files,
                summary.malicious,
                summary.suspicious,
                summary.undetected,
                summary.inconclusive,
                summary.unknown,
                summary.errors
            ),
        }
    }

    pub fn verdict(&self, verdict: Verdict) -> &'static str {
        match (self.lang, verdict) {
            (Lang::En, Verdict::Malicious) => "MALICIOUS",
            (Lang::En, Verdict::Suspicious) => "SUSPICIOUS",
            (Lang::En, Verdict::Undetected) => "UNDETECTED",
            (Lang::En, Verdict::Inconclusive) => "INCONCLUSIVE",
            (Lang::En, Verdict::Unknown) => "UNKNOWN",
            (Lang::Es, Verdict::Malicious) => "MALICIOSO",
            (Lang::Es, Verdict::Suspicious) => "SOSPECHOSO",
            (Lang::Es, Verdict::Undetected) => "NO DETECTADO",
            (Lang::Es, Verdict::Inconclusive) => "INCONCLUSIVO",
            (Lang::Es, Verdict::Unknown) => "DESCONOCIDO",
        }
    }

    pub fn size(&self) -> &'static str {
        self.pick("Size", "Tamaño")
    }

    pub fn kind(&self) -> &'static str {
        self.pick("Type", "Tipo")
    }

    pub fn extension(&self) -> &'static str {
        self.pick("Extension", "Extensión")
    }

    pub fn copy_json(&self) -> &'static str {
        self.pick("Copy JSON", "Copiar JSON")
    }

    pub fn open_json(&self) -> &'static str {
        self.pick("Open JSON", "Abrir JSON")
    }

    pub fn export_combined_json(&self) -> &'static str {
        self.pick("Export combined JSON", "Exportar JSON conjunto")
    }

    pub fn export_all_json(&self) -> &'static str {
        self.pick("Export all JSON", "Exportar JSON de todos")
    }

    pub fn saved_to(&self) -> &'static str {
        self.pick("Saved to", "Guardado en")
    }

    pub fn detonation_empty(&self) -> &'static str {
        self.pick(
            "Run the sample in isolation to see the report here.",
            "Ejecuta la muestra en aislamiento para ver el informe aquí.",
        )
    }

    pub fn detonation_title(&self) -> &'static str {
        self.pick("Sandbox detonation", "Detonación en aislamiento")
    }

    pub fn analysis_title(&self) -> &'static str {
        self.pick("File analysis", "Análisis del archivo")
    }

    pub fn file_details_title(&self) -> &'static str {
        self.pick("File details", "Datos del archivo")
    }

    pub fn engines_title(&self) -> &'static str {
        self.pick("Engines", "Motores")
    }

    pub fn engine_name(&self, engine: &str) -> String {
        let (en, es) = match engine {
            "content-type" => ("Content type", "Tipo de contenido"),
            "pe-structure" => ("PE structure", "Estructura PE"),
            "defender" => ("Windows Defender", "Windows Defender"),
            "yara" => ("YARA", "YARA"),
            "clamav" => ("ClamAV", "ClamAV"),
            _ => return engine.to_string(),
        };
        self.pick(en, es).to_string()
    }

    pub fn engine_status(&self, status: &EngineStatus) -> &'static str {
        match status {
            EngineStatus::Completed => self.pick("Completed", "Completado"),
            EngineStatus::Unavailable { .. } => self.pick("Unavailable", "No disponible"),
            EngineStatus::Failed { .. } => self.pick("Failed", "Fallido"),
            EngineStatus::Skipped { .. } => self.pick("Skipped", "Omitido"),
        }
    }

    pub fn engine_summary(&self, engine: &EngineReport) -> String {
        match &engine.status {
            EngineStatus::Completed => {
                if engine.detections.is_empty() {
                    self.pick("No detections.", "Sin detecciones.").to_string()
                } else {
                    match self.lang {
                        Lang::En => format!("{} detection(s).", engine.detections.len()),
                        Lang::Es => format!("{} detección(es).", engine.detections.len()),
                    }
                }
            }
            EngineStatus::Skipped { reason } => {
                let reason = self.engine_reason(reason);
                match self.lang {
                    Lang::En => format!("Skipped: {reason}."),
                    Lang::Es => format!("Omitido: {reason}."),
                }
            }
            EngineStatus::Unavailable { hint } => match self.lang {
                Lang::En => format!("Unavailable: {hint}"),
                Lang::Es => format!("No disponible: {hint}"),
            },
            EngineStatus::Failed { error } => match self.lang {
                Lang::En => format!("Failed: {error}"),
                Lang::Es => format!("Falló: {error}"),
            },
        }
    }

    pub fn engine_reason(&self, reason: &str) -> String {
        if reason.trim_end_matches('.') == "not a PE image" {
            self.pick("not a PE image", "no es una imagen PE")
                .to_string()
        } else {
            reason.to_string()
        }
    }

    pub fn engine_coverage_complete(&self) -> &'static str {
        self.pick("Full coverage", "Cobertura completa")
    }

    pub fn engine_coverage_partial(&self, scanned: &str, reason: &str) -> String {
        match self.lang {
            Lang::En => format!("Partial coverage ({scanned} scanned; {reason})"),
            Lang::Es => format!("Cobertura parcial ({scanned} analizados; {reason})"),
        }
    }

    pub fn engine_coverage_none(&self, reason: &str) -> String {
        match self.lang {
            Lang::En => format!("No coverage ({reason})"),
            Lang::Es => format!("Sin cobertura ({reason})"),
        }
    }

    pub fn engine_fact_label(&self, name: &str) -> String {
        let (en, es) = match name {
            "result" => ("Result", "Resultado"),
            "caveat" => ("Caveat", "Aviso"),
            "rules" => ("Rules", "Reglas"),
            "matches" => ("Matches", "Coincidencias"),
            "signatures" => ("Signatures", "Firmas"),
            "mode" => ("Mode", "Modo"),
            "daemon" => ("Daemon", "Daemon"),
            "engine" => ("Engine", "Motor"),
            "database" => ("Database", "Base de datos"),
            "scope" => ("Scope", "Alcance"),
            "machine" => ("Machine", "Arquitectura"),
            "sections" => ("Sections", "Secciones"),
            "entry point" => ("Entry point", "Punto de entrada"),
            "imports" => ("Imports", "Importaciones"),
            "import dlls" => ("Imported DLLs", "DLLs importadas"),
            "imports truncated" => ("Imports truncated", "Importaciones truncadas"),
            "entropy max" => ("Peak entropy", "Entropía máxima"),
            _ => return name.to_string(),
        };
        self.pick(en, es).to_string()
    }

    pub fn engine_fact_value(&self, name: &str, value: &str) -> String {
        if self.lang == Lang::En {
            return value.to_string();
        }
        match name {
            "result" if value.contains("found no threats") => {
                "no se encontraron amenazas".to_string()
            }
            "caveat" if value == "Defender may answer from its scan cache, and excluded paths are invisible without admin rights" => {
                "Defender puede responder desde su caché; las rutas excluidas no son visibles sin permisos de administrador".to_string()
            }
            "signatures" => {
                if let Some(count) = value.strip_suffix(" detection(s) reported by ClamAV") {
                    if count == "1" {
                        "1 detección reportada por ClamAV".to_string()
                    } else if count.parse::<u64>().is_ok() {
                        format!("{count} detecciones reportadas por ClamAV")
                    } else {
                        value.to_string()
                    }
                } else {
                    value.to_string()
                }
            }
            "mode" if value == "clamscan (database loaded per file)" => {
                "clamscan (base cargada por archivo)".to_string()
            }
            "mode" if value == "libclamav (in-process)" => {
                "libclamav (en proceso)".to_string()
            }
            "mode" if value == "clamd (database loaded once)" => {
                "clamd (base cargada una vez)".to_string()
            }
            "daemon" if value == "single-file scan: clamscan, no daemon startup" => {
                "análisis de un solo archivo: clamscan, sin daemon".to_string()
            }
            "scope"
                if value == "PE headers, import table, section entropy from bounded samples" =>
            {
                "cabeceras PE, tabla de importaciones y entropía de secciones sobre muestras acotadas"
                    .to_string()
            }
            "imports" if value == "none" => "ninguna".to_string(),
            "imports" if value == "unreadable" => "ilegible".to_string(),
            "imports" => {
                if let Some(count) = value.strip_suffix(" DLLs")
                    && count.parse::<u64>().is_ok()
                {
                    format!("{count} DLL")
                } else {
                    value.to_string()
                }
            }
            "imports truncated" if value == "yes" => "sí".to_string(),
            "entropy max" => {
                if let Some((entropy, rest)) = value.split_once(" in '")
                    && let Some((name, bytes)) = rest.split_once("' over ")
                {
                    format!("{entropy} en «{name}» sobre {bytes}")
                } else {
                    value.to_string()
                }
            }
            _ => value.to_string(),
        }
    }

    pub fn engine_findings_title(&self) -> &'static str {
        self.pick("Findings", "Hallazgos")
    }

    pub fn severity_label(&self, severity: Severity) -> &'static str {
        match severity {
            Severity::Malicious => self.pick("Malicious", "Malicioso"),
            Severity::Suspicious => self.pick("Suspicious", "Sospechoso"),
            Severity::Info => self.pick("Info", "Informativo"),
        }
    }

    pub fn run_summary(
        &self,
        processes: usize,
        connections: usize,
        files: usize,
        registry: usize,
    ) -> String {
        let process = if processes == 1 {
            "process"
        } else {
            "processes"
        };
        let connection = if connections == 1 {
            "connection"
        } else {
            "connections"
        };
        let file = if files == 1 { "file" } else { "files" };
        let value = if registry == 1 { "value" } else { "values" };
        let proceso = if processes == 1 {
            "proceso"
        } else {
            "procesos"
        };
        let conexion = if connections == 1 {
            "conexión"
        } else {
            "conexiones"
        };
        let archivo = if files == 1 { "archivo" } else { "archivos" };
        let valor = if registry == 1 { "valor" } else { "valores" };
        let files_es = if files == 1 {
            format!("{files} {archivo} creado o modificado")
        } else {
            format!("{files} {archivo} creados o modificados")
        };
        let registry_es = if registry == 1 {
            format!("{registry} {valor} de registro cambiado")
        } else {
            format!("{registry} {valor} de registro cambiados")
        };
        match self.lang {
            Lang::En => format!(
                "Run details: {processes} {process}, {connections} {connection}, {files} {file} created or modified, {registry} registry {value} changed."
            ),
            Lang::Es => format!(
                "Detalles de la corrida: {processes} {proceso}, {connections} {conexion}, {files_es}, {registry_es}."
            ),
        }
    }

    pub fn run_summary_dropped(&self, files: usize) -> String {
        let file = if files == 1 { "file" } else { "files" };
        match self.lang {
            Lang::En => format!("{files} {file} copied out for scanning."),
            Lang::Es => {
                let archivo = if files == 1 { "archivo" } else { "archivos" };
                let copied = if files == 1 { "copiado" } else { "copiados" };
                format!("{files} {archivo} {copied} para escanear.")
            }
        }
    }

    pub fn run_summary_no_behavior(&self) -> &'static str {
        self.pick(
            "No known technique matched the recorded evidence; the evidence is listed below.",
            "Ninguna técnica conocida coincide con la evidencia registrada; la evidencia está listada abajo.",
        )
    }

    pub fn run_summary_processes(&self, names: &str) -> String {
        match self.lang {
            Lang::En => format!("Processes: {names}"),
            Lang::Es => format!("Procesos: {names}"),
        }
    }

    pub fn run_summary_connections(&self, remotes: &str) -> String {
        match self.lang {
            Lang::En => format!("Remote endpoints: {remotes}"),
            Lang::Es => format!("Destinos remotos: {remotes}"),
        }
    }

    pub fn run_summary_title(&self) -> &'static str {
        self.pick("Run summary", "Resumen de la corrida")
    }

    pub fn dns_title(&self) -> &'static str {
        self.pick("DNS", "DNS")
    }

    pub fn dns_queries(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("DNS queries ({count})"),
            Lang::Es => format!("Consultas DNS ({count})"),
        }
    }

    pub fn dns_queries_note(&self) -> &'static str {
        self.pick(
            "names and answers observed by the DNS client, including failed lookups",
            "nombres y respuestas observados por el cliente DNS, incluidas las búsquedas fallidas",
        )
    }

    pub fn dns_cache(&self, names: &str) -> String {
        match self.lang {
            Lang::En => format!("cache: {names}"),
            Lang::Es => format!("caché: {names}"),
        }
    }

    pub fn dns_sink(&self, names: &str) -> String {
        match self.lang {
            Lang::En => format!("sink: {names}"),
            Lang::Es => format!("sink: {names}"),
        }
    }

    pub fn sni(&self, names: &str) -> String {
        match self.lang {
            Lang::En => format!("SNI: {names}"),
            Lang::Es => format!("SNI: {names}"),
        }
    }

    pub fn caveats_title(&self) -> &'static str {
        self.pick("Limits and caveats", "Límites y advertencias")
    }

    /// Limits and caveats are written by `vcd-core` in English. Translate the
    /// known ones and keep dynamic error text raw, as unknown engine facts are.
    pub fn detonation_caveat(&self, caveat: &str) -> String {
        if self.lang == Lang::En {
            return caveat.to_string();
        }
        if let Some(text) = static_detonation_caveat(caveat) {
            return text.to_string();
        }
        dynamic_detonation_caveat(caveat).unwrap_or_else(|| caveat.to_string())
    }

    pub fn activity_title(&self) -> &'static str {
        self.pick("Described activity", "Actividad descrita")
    }

    pub fn activity_note(&self) -> &'static str {
        self.pick(
            "the recorded evidence in plain language; technique findings, when present, are above",
            "la evidencia registrada en lenguaje llano; las técnicas, cuando las hay, están arriba",
        )
    }

    pub fn activity_process(&self, name: &str, pid: u32, command: &str) -> String {
        let command = if command.is_empty() {
            String::new()
        } else {
            format!(": {command}")
        };
        match self.lang {
            Lang::En => format!("Started {name} (pid {pid}){command}"),
            Lang::Es => format!("Inició {name} (pid {pid}){command}"),
        }
    }

    pub fn activity_connection(&self, remote: &str, pid: u32, state: &str) -> String {
        match self.lang {
            Lang::En => format!("Connected to {remote} (pid {pid}, {state})"),
            Lang::Es => format!("Conectó a {remote} (pid {pid}, {state})"),
        }
    }

    pub fn activity_udp(&self, local: &str, pid: u32) -> String {
        match self.lang {
            Lang::En => format!("Opened a UDP socket at {local} (pid {pid})"),
            Lang::Es => format!("Abrió un socket UDP en {local} (pid {pid})"),
        }
    }

    pub fn activity_dns(&self, name: &str) -> String {
        match self.lang {
            Lang::En => format!("DNS name in the final cache: {name}"),
            Lang::Es => format!("Nombre DNS en la caché final: {name}"),
        }
    }

    pub fn activity_created(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Created file {path}"),
            Lang::Es => format!("Creó el archivo {path}"),
        }
    }

    pub fn activity_modified(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Modified file {path}"),
            Lang::Es => format!("Modificó el archivo {path}"),
        }
    }

    pub fn activity_dropped(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Copied out for scanning: {path}"),
            Lang::Es => format!("Copió para escanear: {path}"),
        }
    }

    pub fn activity_registry(&self, path: &str) -> String {
        match self.lang {
            Lang::En => format!("Changed registry value {path}"),
            Lang::Es => format!("Cambió el valor de registro {path}"),
        }
    }

    pub fn activity_stream(&self, path: &str, name: &str, size: &str) -> String {
        match self.lang {
            Lang::En => format!("Added stream {name} to {path} ({size} bytes)"),
            Lang::Es => format!("Agregó el flujo {name} a {path} ({size} bytes)"),
        }
    }

    pub fn activity_reparse(&self, path: &str, target: &str) -> String {
        match self.lang {
            Lang::En => format!("Set a reparse point on {path} -> {target}"),
            Lang::Es => format!("Creó un punto de reanálisis en {path} -> {target}"),
        }
    }

    pub fn activity_memory(&self, name: &str, pid: u32, size: u64) -> String {
        match self.lang {
            Lang::En => format!("Dumped memory of {name} (pid {pid}, {size} bytes)"),
            Lang::Es => format!("Volcó memoria de {name} (pid {pid}, {size} bytes)"),
        }
    }

    pub fn activity_persistence(&self, entry: &str) -> String {
        match self.lang {
            Lang::En => format!("Persistence entry: {entry}"),
            Lang::Es => format!("Entrada de persistencia: {entry}"),
        }
    }

    pub fn activity_more(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("... {count} more; the JSON output has the full evidence"),
            Lang::Es => format!("... {count} más; el JSON tiene la evidencia completa"),
        }
    }

    pub fn runs_label(&self) -> &'static str {
        self.pick("Runs", "Corridas")
    }

    pub fn runs_hint(&self) -> &'static str {
        self.pick(
            "each run starts a fresh sandbox; later runs last longer",
            "cada corrida inicia un sandbox nuevo; las siguientes duran más",
        )
    }

    pub fn campaign_title(&self, runs: usize) -> String {
        match self.lang {
            Lang::En => format!("Detonation campaign ({runs} runs)"),
            Lang::Es => format!("Campaña de detonación ({runs} corridas)"),
        }
    }

    pub fn campaign_summary(
        &self,
        completed: usize,
        planned: usize,
        failed: usize,
        seconds: f64,
    ) -> String {
        match self.lang {
            Lang::En => format!(
                "{completed}/{planned} runs completed, {failed} failed, {seconds:.1} s of evidence"
            ),
            Lang::Es => format!(
                "{completed}/{planned} corridas completadas, {failed} fallidas, {seconds:.1} s de evidencia"
            ),
        }
    }

    pub fn campaign_failed(&self, run: u32, error: &str) -> String {
        match self.lang {
            Lang::En => format!("Run {run} failed: {error}"),
            Lang::Es => format!("La corrida {run} falló: {error}"),
        }
    }

    pub fn campaign_run_line(
        &self,
        run: u32,
        executed: bool,
        timed_out: bool,
        seconds: f64,
        observations: usize,
    ) -> String {
        let status = match (self.lang, executed) {
            (Lang::En, true) => "executed",
            (Lang::En, false) => "not executed",
            (Lang::Es, true) => "ejecutada",
            (Lang::Es, false) => "no ejecutada",
        };
        let timed = if timed_out {
            match self.lang {
                Lang::En => ", timed out (partial data)",
                Lang::Es => ", se agotó el tiempo (datos parciales)",
            }
        } else {
            ""
        };
        match self.lang {
            Lang::En => {
                format!("Run {run}: {status}, {seconds:.1} s, {observations} observation(s){timed}")
            }
            Lang::Es => format!(
                "Corrida {run}: {status}, {seconds:.1} s, {observations} observación(es){timed}"
            ),
        }
    }

    pub fn campaign_run_details(&self, run: u32) -> String {
        match self.lang {
            Lang::En => format!("Run {run} details"),
            Lang::Es => format!("Detalle de la corrida {run}"),
        }
    }

    pub fn backend(&self) -> &'static str {
        self.pick("backend", "aislamiento")
    }

    pub fn sample(&self) -> &'static str {
        self.pick("sample", "muestra")
    }

    pub fn executed(&self, executed: bool, timed_out: bool, seconds: f64) -> String {
        let status = match (self.lang, executed) {
            (Lang::En, true) => "yes",
            (Lang::En, false) => "no",
            (Lang::Es, true) => "sí",
            (Lang::Es, false) => "no",
        };
        let timed = if timed_out {
            match self.lang {
                Lang::En => ", timed out (partial data)",
                Lang::Es => ", se agotó el tiempo (datos parciales)",
            }
        } else {
            ""
        };

        match self.lang {
            Lang::En => format!("executed: {status} | {seconds:.1} s{timed}"),
            Lang::Es => format!("ejecutado: {status} | {seconds:.1} s{timed}"),
        }
    }

    pub fn memory_dumps(&self, files: usize, mb: u64) -> String {
        match self.lang {
            Lang::En => format!("memory dumps: {files} ({mb} MB)"),
            Lang::Es => format!("volcados de memoria: {files} ({mb} MB)"),
        }
    }

    pub fn network(&self, enabled: bool) -> String {
        match (self.lang, enabled) {
            (Lang::En, true) => "network: enabled".to_string(),
            (Lang::En, false) => "network: disabled".to_string(),
            (Lang::Es, true) => "red: habilitada".to_string(),
            (Lang::Es, false) => "red: deshabilitada".to_string(),
        }
    }

    pub fn process_tree(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("process tree ({count})"),
            Lang::Es => format!("árbol de procesos ({count})"),
        }
    }

    pub fn timeline(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("timeline ({count})"),
            Lang::Es => format!("línea de tiempo ({count})"),
        }
    }

    pub fn etw(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("ETW events ({count})"),
            Lang::Es => format!("eventos ETW ({count})"),
        }
    }

    pub fn behavior(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("observed behavior ({count})"),
            Lang::Es => format!("comportamiento observado ({count})"),
        }
    }

    pub fn behavior_intro(&self) -> &'static str {
        self.pick(
            "what the sample did inside the container, in plain language",
            "qué hizo la muestra dentro del contenedor, en lenguaje sencillo",
        )
    }

    pub fn behavior_note(&self) -> &'static str {
        self.pick(
            "observations, not a verdict; benign software can do the same",
            "observaciones, no un veredicto; software legítimo puede hacer lo mismo",
        )
    }

    pub fn malware_kinds_title(&self) -> &'static str {
        self.pick("Compatible malware types", "Tipos de malware compatibles")
    }

    pub fn malware_kind(&self, kind: &str) -> &'static str {
        let (en, es) = match kind {
            "ransomware" => ("ransomware", "ransomware"),
            "stealer" => ("infostealer", "infostealer"),
            "loader" => ("loader", "loader"),
            "worm" => ("worm", "gusano"),
            "backdoor" => ("backdoor", "backdoor"),
            "wiper" => ("wiper", "wiper"),
            _ => ("other", "otro"),
        };
        self.pick(en, es)
    }

    pub fn malware_kinds_note(&self) -> &'static str {
        self.pick(
            "compatibility from observed techniques, not a verdict",
            "compatibilidad según técnicas observadas, no un veredicto",
        )
    }

    pub fn behavior_category(&self, technique: &str) -> &'static str {
        let (en, es) = if technique.starts_with("T1003") || technique.starts_with("T1555") {
            ("Credentials", "Credenciales")
        } else if technique.starts_with("T1562")
            || technique.starts_with("T1490")
            || technique.starts_with("T1070")
            || technique.starts_with("T1014")
            || technique.starts_with("T1036")
            || technique.starts_with("T1564")
        {
            ("Defense evasion", "Evasión de defensas")
        } else if technique.starts_with("T1071") || technique.starts_with("T1568") {
            ("Network", "Red")
        } else if technique.starts_with("T1033")
            || technique.starts_with("T1087")
            || technique.starts_with("T1018")
            || technique.starts_with("T1482")
            || technique.starts_with("T1082")
            || technique.starts_with("T1057")
            || technique.starts_with("T1049")
            || technique.starts_with("T1016")
            || technique.starts_with("T1046")
        {
            ("Discovery", "Descubrimiento")
        } else if technique.starts_with("T1021") || technique.starts_with("T1570") {
            ("Lateral movement", "Movimiento lateral")
        } else if technique.starts_with("T1486") || technique.starts_with("T1485") {
            ("Impact", "Impacto")
        } else if technique.starts_with("T1204")
            || technique.starts_with("T1059")
            || technique.starts_with("T1218")
            || technique.starts_with("T1105")
            || technique.starts_with("T1127")
            || technique.starts_with("T1129")
            || technique.starts_with("T1140")
            || technique.starts_with("T1197")
            || technique.starts_with("T1047")
        {
            ("Execution", "Ejecución")
        } else if technique.starts_with("T1547")
            || technique.starts_with("T1543")
            || technique.starts_with("T1053")
            || technique.starts_with("T1546")
            || technique.starts_with("T1574")
        {
            ("Persistence", "Persistencia")
        } else {
            ("Other", "Otros")
        };
        self.pick(en, es)
    }

    pub fn behavior_description(&self, technique: &str) -> &'static str {
        let (en, es) = match technique {
            "T1486" => (
                "encrypted files or left a ransom note, compatible with ransomware",
                "cifró archivos o dejó una nota de rescate, compatible con ransomware",
            ),
            "T1485" => ("deleted files in bulk", "borró archivos en masa"),
            "T1547.001" => (
                "configured itself to start with Windows",
                "se configuró para arrancar con Windows",
            ),
            "T1547.004" => (
                "modified Winlogon to run code at sign-in",
                "modificó Winlogon para ejecutar código al iniciar sesión",
            ),
            "T1546.012" => (
                "hijacked a program through Image File Execution Options",
                "secuestró un programa mediante Image File Execution Options",
            ),
            "T1546.015" => (
                "registered a COM component to load code",
                "registró un componente COM para cargar código",
            ),
            "T1546.010" => (
                "configured AppInit to load a DLL into every process",
                "configuró AppInit para cargar una DLL en todos los procesos",
            ),
            "T1546.007" => (
                "registered a Netsh helper DLL",
                "registró una DLL auxiliar de Netsh",
            ),
            "T1547.005" => (
                "registered a security support provider",
                "registró un proveedor de seguridad",
            ),
            "T1036.005" => (
                "ran a binary with a Windows system name from another folder",
                "ejecutó un binario con nombre de sistema de Windows desde otra carpeta",
            ),
            "T1543.003" => (
                "created or changed a Windows service or driver",
                "creó o modificó un servicio o driver de Windows",
            ),
            "T1014" => (
                "loaded, attempted to load or dropped a kernel driver, which can hide files, processes or registry keys",
                "cargó, intentó cargar o dejó un driver de kernel, que puede ocultar archivos, procesos o claves del registro",
            ),
            "T1564.004" => (
                "used an alternate data stream or a reparse point to hide or redirect a file",
                "usó un flujo alternativo o un punto de reanálisis para ocultar o redirigir un archivo",
            ),
            "T1053.005" => (
                "created or changed a scheduled task",
                "creó o modificó una tarea programada",
            ),
            "T1546.003" => (
                "created a permanent WMI subscription",
                "creó una suscripción WMI permanente",
            ),
            "T1003.001" => (
                "tried to dump LSASS credentials",
                "intentó volcar credenciales de LSASS",
            ),
            "T1003.002" => (
                "tried to copy SAM or registry hives",
                "intentó copiar SAM o colmenas del registro",
            ),
            "T1003.003" => (
                "tried to extract the NTDS database",
                "intentó extraer la base de datos NTDS",
            ),
            "T1555.003" => (
                "read or copied a browser password store",
                "leyó o copió el almacén de contraseñas del navegador",
            ),
            "T1555.004" => (
                "enumerated Windows Credential Manager",
                "enumeró el Administrador de credenciales de Windows",
            ),
            "T1033" => ("queried the current user", "consultó el usuario actual"),
            "T1087" => (
                "enumerated local or domain accounts",
                "enumeró cuentas locales o de dominio",
            ),
            "T1018" => (
                "enumerated remote systems or shares",
                "enumeró sistemas remotos o recursos compartidos",
            ),
            "T1482" => (
                "enumerated domain trusts",
                "enumeró relaciones de confianza del dominio",
            ),
            "T1082" => (
                "queried system information",
                "consultó información del sistema",
            ),
            "T1057" => (
                "listed running processes",
                "listó los procesos en ejecución",
            ),
            "T1049" => ("listed network connections", "listó las conexiones de red"),
            "T1016" => (
                "queried the network configuration",
                "consultó la configuración de red",
            ),
            "T1046" => (
                "touched several hosts on the SMB/RPC ports, compatible with service discovery",
                "tocó varios equipos en los puertos SMB/RPC, compatible con descubrimiento de servicios",
            ),
            "T1021.001" => (
                "opened a Remote Desktop session to another host",
                "abrió una sesión de Escritorio remoto a otro equipo",
            ),
            "T1021.002" => (
                "used SMB, an admin share or a remote service",
                "usó SMB, un recurso administrativo o un servicio remoto",
            ),
            "T1021.006" => (
                "ran a command through WinRM on another host",
                "ejecutó un comando mediante WinRM en otro equipo",
            ),
            "T1570" => (
                "copied a file to a remote share",
                "copió un archivo a un recurso compartido remoto",
            ),
            "T1562.001" => (
                "tried to disable security protections",
                "intentó desactivar protecciones de seguridad",
            ),
            "T1562.002" => (
                "tried to disable Windows event logging",
                "intentó desactivar el registro de eventos de Windows",
            ),
            "T1562.004" => (
                "tried to disable the Windows firewall",
                "intentó desactivar el firewall de Windows",
            ),
            "T1490" => (
                "tried to block system recovery",
                "intentó impedir la recuperación del sistema",
            ),
            "T1070.001" => ("cleared event logs", "borró registros de eventos"),
            "T1105" => (
                "downloaded or dropped an executable or script",
                "descargó o dejó un ejecutable o script",
            ),
            "T1129" => (
                "loaded a library it placed in a user-writable folder",
                "cargó una biblioteca que dejó en una carpeta escribible por el usuario",
            ),
            "T1574.002" => (
                "loaded a system-named DLL from a user-writable folder",
                "cargó una DLL con nombre de sistema desde una carpeta escribible por el usuario",
            ),
            "T1127.001" => (
                "ran a project through MSBuild",
                "ejecutó un proyecto mediante MSBuild",
            ),
            "T1140" => (
                "decoded content to hide it",
                "decodificó contenido para ocultarlo",
            ),
            "T1197" => ("created a BITS job", "creó un trabajo BITS"),
            "T1047" => (
                "created a process through WMI",
                "creó un proceso mediante WMI",
            ),
            "T1059.001" => ("ran encoded PowerShell", "ejecutó PowerShell codificado"),
            "T1059.005" => (
                "ran a script with Windows Script Host",
                "ejecutó un script con Windows Script Host",
            ),
            "T1218.004" => (
                "loaded code through InstallUtil",
                "cargó código mediante InstallUtil",
            ),
            "T1218.003" => ("loaded code through CMSTP", "cargó código mediante CMSTP"),
            "T1218.008" => (
                "loaded code through Odbcconf",
                "cargó código mediante Odbcconf",
            ),
            "T1218.012" => (
                "opened a console through MMC",
                "abrió una consola mediante MMC",
            ),
            "T1218.005" => (
                "ran an HTML application through mshta",
                "ejecutó una aplicación HTML mediante mshta",
            ),
            "T1218.010" => (
                "ran a script through regsvr32",
                "ejecutó un script mediante regsvr32",
            ),
            "T1218.011" => (
                "ran a DLL through rundll32",
                "ejecutó una DLL mediante rundll32",
            ),
            "T1218.007" => (
                "ran an installer through msiexec, including a remote or user-folder package",
                "ejecutó un instalador mediante msiexec, incluso un paquete remoto o de una carpeta del usuario",
            ),
            "T1218.009" => (
                "registered a .NET assembly with Regasm or Regsvcs",
                "registró un ensamblado .NET con Regasm o Regsvcs",
            ),
            "T1204.002" => (
                "an Office application opened a shell",
                "una aplicación de Office abrió una shell",
            ),
            "T1568.002" => (
                "generated many failed DNS lookups, compatible with a DGA",
                "generó muchas consultas DNS fallidas, compatible con una DGA",
            ),
            "T1071" => (
                "connected to a direct IP without an observed DNS answer",
                "conectó a una IP directa sin una respuesta DNS observada",
            ),
            "T1071.004" => (
                "sent long-label DNS queries to the same domain, compatible with DNS tunneling",
                "envió consultas DNS con etiquetas largas al mismo dominio, compatible con tunelización DNS",
            ),
            _ if technique.starts_with("T1003") => (
                "tried to access stored credentials",
                "intentó acceder a credenciales almacenadas",
            ),
            _ if technique.starts_with("T1218") => (
                "ran content through a signed system binary",
                "ejecutó contenido mediante un binario firmado del sistema",
            ),
            _ => ("observed activity", "actividad observada"),
        };
        self.pick(en, es)
    }

    pub fn timeline_kind(&self, kind: TimelineKind) -> &'static str {
        match (self.lang, kind) {
            (Lang::En, TimelineKind::Process) => "process",
            (Lang::En, TimelineKind::Connection) => "connection",
            (Lang::En, TimelineKind::FileCreated) => "file +",
            (Lang::En, TimelineKind::FileModified) => "file ~",
            (Lang::En, TimelineKind::SampleExit) => "exit",
            (Lang::En, TimelineKind::Registry) => "registry",
            (Lang::En, TimelineKind::Dns) => "dns",
            (Lang::Es, TimelineKind::Process) => "proceso",
            (Lang::Es, TimelineKind::Connection) => "conexión",
            (Lang::Es, TimelineKind::FileCreated) => "archivo +",
            (Lang::Es, TimelineKind::FileModified) => "archivo ~",
            (Lang::Es, TimelineKind::SampleExit) => "salida",
            (Lang::Es, TimelineKind::Registry) => "registro",
            (Lang::Es, TimelineKind::Dns) => "dns",
        }
    }

    pub fn dropped_scan_failed(&self) -> &'static str {
        self.pick(
            "dropped files could not be scanned",
            "no se pudieron analizar los archivos dejados",
        )
    }

    pub fn connections(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("connections ({count})"),
            Lang::Es => format!("conexiones ({count})"),
        }
    }

    pub fn udp(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("UDP endpoints ({count})"),
            Lang::Es => format!("endpoints UDP ({count})"),
        }
    }

    pub fn file_events(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("file events ({count})"),
            Lang::Es => format!("archivos creados o modificados ({count})"),
        }
    }

    pub fn files_created(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("files created ({count})"),
            Lang::Es => format!("archivos creados ({count})"),
        }
    }

    pub fn registry_changes(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("registry changes ({count})"),
            Lang::Es => format!("cambios en el registro ({count})"),
        }
    }

    pub fn persistence(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("persistence ({count})"),
            Lang::Es => format!("persistencia ({count})"),
        }
    }

    pub fn dropped(&self, count: usize) -> String {
        match self.lang {
            Lang::En => format!("dropped files kept ({count})"),
            Lang::Es => format!("archivos dejados por la muestra ({count})"),
        }
    }

    pub fn not_runnable(&self, extension: &str) -> String {
        match self.lang {
            Lang::En => format!("not executed: {extension} is not runnable"),
            Lang::Es => format!("no ejecutado: {extension} no es ejecutable"),
        }
    }

    pub fn detonation_only(&self) -> &'static str {
        self.pick(
            "the sandbox launches the file as it is, so it needs an executable or script name (.exe, .bat, .ps1, …)",
            "el aislamiento lanza el archivo tal cual, así que necesita un nombre de ejecutable o script (.exe, .bat, .ps1, …)",
        )
    }

    pub fn detonate_action(&self) -> &'static str {
        self.pick("Load in a sandbox…", "Ejecutar aislado…")
    }

    pub fn sandbox_title(&self) -> &'static str {
        self.pick("Load in a sandbox", "Ejecutar aislado")
    }

    pub fn sandbox_body(&self) -> &'static str {
        self.pick(
            "The sample runs isolated from your system. Pick the backend; the VM gives the\n\
             stronger boundary and Sandboxie is the shared-kernel fallback.",
            "La muestra se ejecuta aislada de tu sistema. Elige el tipo de aislamiento; la VM\n\
             ofrece la barrera más fuerte y Sandboxie es el fallback de kernel compartido.",
        )
    }

    pub fn recommended(&self) -> &'static str {
        self.pick("recommended", "recomendado")
    }

    pub fn backend_windows(&self) -> &'static str {
        self.pick(
            "virtual machine: the sample cannot touch the real system",
            "máquina virtual: la muestra no puede tocar el sistema real",
        )
    }

    pub fn memory_capture(&self) -> &'static str {
        self.pick(
            "Capture memory of the running sample tree (slower)",
            "Capturar memoria del árbol de la muestra en ejecución (más lento)",
        )
    }

    pub fn memory_hint(&self) -> &'static str {
        self.pick(
            "Memory dumps stay in the run workspace and can contain sensitive data; large processes are skipped.",
            "Los volcados quedan en el workspace de la corrida y pueden contener datos sensibles; los procesos grandes se omiten.",
        )
    }

    pub fn network_jail_capture(&self) -> &'static str {
        self.pick(
            "Controlled network (block outbound)",
            "Red controlada (bloquear salida)",
        )
    }

    pub fn network_jail_hint(&self) -> &'static str {
        self.pick(
            "Names still resolve, but connections are blocked; attempted DNS is reported.",
            "Los nombres se resuelven igual, pero las conexiones se bloquean; se reportan los intentos de DNS.",
        )
    }

    pub fn backend_sandboxie(&self) -> &'static str {
        self.pick(
            "shared kernel: works on any Windows edition, weaker boundary; it asks for administrator once per run for ETW",
            "kernel compartido: funciona en cualquier edición de Windows, barrera más débil; pide administrador una vez por análisis para ETW",
        )
    }

    pub fn no_backend_pro(&self) -> &'static str {
        self.pick(
            "No backend is available yet. Enable Windows Sandbox (administrator + reboot), or install Sandboxie-Plus.",
            "Todavía no hay ningún aislamiento disponible. Habilita Windows Sandbox (administrador + reinicio) o instala Sandboxie-Plus.",
        )
    }

    pub fn no_backend_home(&self) -> &'static str {
        self.pick(
            "Windows Sandbox is not available here; it needs Pro/Enterprise. Sandboxie-Plus works on every Windows edition.",
            "Windows Sandbox no está disponible aquí; necesita Pro/Enterprise. Sandboxie-Plus funciona en cualquier edición de Windows.",
        )
    }

    pub fn install_sandboxie(&self) -> &'static str {
        self.pick("Install Sandboxie-Plus…", "Instalar Sandboxie-Plus…")
    }

    pub fn sandboxie_missing_hint(&self) -> &'static str {
        self.pick(
            "Sandboxie-Plus adds the shared-kernel backend; it works on every Windows edition.",
            "Sandboxie-Plus añade el aislamiento de kernel compartido; funciona en cualquier edición de Windows.",
        )
    }

    pub fn windows_sandbox_missing_hint(&self) -> &'static str {
        self.pick(
            "Windows Sandbox is not enabled; Sandboxie is the only available backend.",
            "Windows Sandbox no está habilitado; Sandboxie es el único aislamiento disponible.",
        )
    }

    pub fn sandboxie_install_hint(&self) -> &'static str {
        self.pick(
            "Windows names Windows PowerShell in the UAC prompt; the app downloads the installer, checks its pinned SHA-256 and runs it silently. It installs Sandboxie's kernel driver and SbieSvc service, with the installer's own prompts suppressed.",
            "Windows muestra Windows PowerShell en el aviso de UAC; después la app descarga el instalador, comprueba su SHA-256 fijado y lo ejecuta en silencio. Instala el driver de kernel y el servicio SbieSvc de Sandboxie, con los avisos del instalador suprimidos.",
        )
    }

    pub fn installing_sandboxie(&self) -> &'static str {
        self.pick(
            "installing Sandboxie-Plus (about 25 MB)…",
            "instalando Sandboxie-Plus (unos 25 MB)…",
        )
    }

    pub fn enable_sandbox(&self) -> &'static str {
        self.pick("Enable Windows Sandbox…", "Habilitar Windows Sandbox…")
    }

    pub fn enable_notice(&self, log: &str) -> String {
        match self.lang {
            Lang::En => {
                format!("accept the administrator prompt; a reboot is required (log: {log})")
            }
            Lang::Es => {
                format!("acepta la solicitud de administrador; hace falta reiniciar (log: {log})")
            }
        }
    }

    pub fn clamav_dialog_title(&self) -> &'static str {
        self.pick("ClamAV is not installed", "ClamAV no está instalado")
    }

    pub fn clamav_dialog_body(&self) -> &'static str {
        self.pick(
            "ClamAV adds its own signature engine (~3.6 M signatures) on top of\n\
             Defender and YARA. The download is about 500 MB, goes into your\n\
             user profile, and needs no administrator.",
            "ClamAV suma su propio motor de firmas (~3,6 M) además de Defender\n\
             y YARA. La descarga son unos 500 MB, va a tu perfil de usuario\n\
             y no requiere administrador.",
        )
    }

    pub fn download_clamav(&self) -> &'static str {
        self.pick("Download ClamAV", "Descargar ClamAV")
    }

    pub fn retry(&self) -> &'static str {
        self.pick("Retry", "Reintentar")
    }

    pub fn not_now(&self) -> &'static str {
        self.pick("Not now", "Ahora no")
    }

    pub fn install_step(&self, step: InstallStep) -> &'static str {
        match self.lang {
            // English lives in core, so the CLI prints the same sentences.
            Lang::En => step.english(),
            Lang::Es => match step {
                InstallStep::Downloading => "Descargando ClamAV (unos 214 MB)…",
                InstallStep::Extracting => "Extrayendo sin instalar…",
                InstallStep::Updating => "Descargando la base de firmas (unos 300 MB)…",
                InstallStep::Verifying => "Comprobando la base de firmas…",
                InstallStep::Ready => "ClamAV está listo",
            },
        }
    }
}

/// Caveats with a fixed wording from `vcd-core`; unknown text returns `None`
/// and stays in the source language.
fn static_detonation_caveat(caveat: &str) -> Option<&'static str> {
    Some(match caveat {
        "files are found by a snapshot and are not attributed to a process" => {
            "los archivos se encuentran mediante una instantánea y no se atribuyen a un proceso"
        }
        "the DNS cache list is the system cache at the end of the run; dns-query ETW events, when present, are per process" => {
            "la lista de caché DNS es la caché del sistema al final de la ejecución; los eventos ETW de consulta DNS, cuando existen, son por proceso"
        }
        "UDP endpoints are bound sockets: a bound socket is not proof of traffic, and UDP has no remote peer here" => {
            "los extremos UDP son sockets vinculados: un socket vinculado no prueba tráfico, y UDP no tiene par remoto aquí"
        }
        "observed behavior maps evidence to ATT&CK techniques for orientation, not a malware verdict; benign software can do the same" => {
            "el comportamiento observado asigna evidencia a técnicas ATT&CK como orientación, no es un veredicto de malware; el software legítimo puede hacer lo mismo"
        }
        "behavior rules that need ETW attribution (file creation/deletion, registry keys not covered by the snapshot and DNS queries) were not evaluated; the ETW failure is reported separately" => {
            "no se evaluaron las reglas de comportamiento que necesitan atribución ETW (creación/eliminación de archivos, claves de registro no cubiertas por la instantánea y consultas DNS); el fallo de ETW se informa por separado"
        }
        "direct-IP and DGA observations use the ETW DNS answers from this run; cached lookups are not mapped to an IP and can make a resolved connection look direct" => {
            "las observaciones de IP directa y DGA usan las respuestas DNS de ETW de esta ejecución; las consultas en caché no se asignan a una IP y pueden hacer que una conexión resuelta parezca directa"
        }
        "files under known guest caches (AppData\\Local\\Packages, AppData\\Local\\Microsoft\\Windows, AppData\\Local\\Microsoft\\Edge, CatRoot2) are recorded in the file inventory but are not copied out or scanned automatically" => {
            "los archivos bajo cachés conocidas del invitado (AppData\\Local\\Packages, AppData\\Local\\Microsoft\\Windows, AppData\\Local\\Microsoft\\Edge, CatRoot2) se registran en el inventario pero no se copian ni se analizan automáticamente"
        }
        "processes and connections are sampled every 250 ms; very short-lived ones can be missed" => {
            "los procesos y las conexiones se muestrean cada 250 ms; los muy efímeros pueden pasarse por alto"
        }
        "files are collected at the end of the run while the sample may still be running; a file being written can be recorded partially" => {
            "los archivos se recopilan al final de la ejecución mientras la muestra puede seguir ejecutándose; un archivo que se está escribiendo puede registrarse parcialmente"
        }
        "no observed behaviour is not proof of benign behaviour" => {
            "no observar comportamiento no prueba que sea benigno"
        }
        "telemetry is written from inside the sandbox; a sample that targets the harness can tamper with it" => {
            "la telemetría se escribe desde dentro del sandbox; una muestra que ataque la infraestructura de análisis puede manipularla"
        }
        "it exited before acting: the guest's real-time protection can block a sample, and nothing observed is not proof of benign behaviour" => {
            "terminó antes de actuar: la protección en tiempo real del invitado puede bloquear una muestra, y no observar nada no prueba que sea benigno"
        }
        "it exited before acting: the host's real-time protection can block a sample, and nothing observed is not proof of benign behaviour" => {
            "terminó antes de actuar: la protección en tiempo real del host puede bloquear una muestra, y no observar nada no prueba que sea benigno"
        }
        "memory dumps are written to the run workspace and can contain sensitive data" => {
            "los volcados de memoria se escriben en el espacio de trabajo de la ejecución y pueden contener datos sensibles"
        }
        "memory capture was requested but no dump was collected; the sample tree had exited or exceeded the caps" => {
            "se solicitó captura de memoria pero no se recopiló ningún volcado; el árbol de la muestra había terminado o superó los límites"
        }
        "memory capture was requested but no dump was collected; the host watcher could not dump a live boxed process, and the collection warnings name the reason" => {
            "se solicitó captura de memoria pero no se recopiló ningún volcado; el vigilante del host no pudo volcar un proceso vivo del sandbox y los avisos de recopilación indican el motivo"
        }
        "network jailed: outbound is blocked; the report shows attempted DNS, not responses, and a blocked connection can be missed by polling" => {
            "red aislada: la salida está bloqueada; el informe muestra intentos de DNS, no respuestas, y una conexión bloqueada puede pasarse por alto con el muestreo"
        }
        "DNS was answered by a local sink that maps every name to 127.0.0.1; the list can include system queries, not only the sample's" => {
            "un sumidero local respondió al DNS asignando cada nombre a 127.0.0.1; la lista puede incluir consultas del sistema, no solo de la muestra"
        }
        "the sink answers every name, so NXDOMAIN-based DGA scoring cannot fire in a jailed run" => {
            "el sumidero responde a todos los nombres, así que la puntuación DGA basada en NXDOMAIN no puede activarse en una ejecución aislada"
        }
        "SNI names come from a loopback TLS listener on port 443; a client that sends no SNI or uses another port is not captured" => {
            "los nombres SNI provienen de un listener TLS de loopback en el puerto 443; un cliente que no envía SNI o usa otro puerto no se captura"
        }
        "the guest could not confirm the outbound block; treat the network as reachable" => {
            "el invitado no pudo confirmar el bloqueo de salida; considera la red accesible"
        }
        "real-time protection inside the disposable sandbox was disabled for the run, so the sample can act" => {
            "la protección en tiempo real dentro del sandbox desechable se desactivó para la ejecución, así que la muestra puede actuar"
        }
        "real-time protection inside the sandbox could not be disabled, so the guest's Defender can block or remove the sample before it acts" => {
            "no se pudo desactivar la protección en tiempo real dentro del sandbox, así que el Defender del invitado puede bloquear o eliminar la muestra antes de que actúe"
        }
        "no run completed; the campaign has no evidence" => {
            "no se completó ninguna ejecución; la campaña no tiene evidencia"
        }
        "networking enabled" => "red habilitada",
        "networking disabled" => "red deshabilitada",
        "direct network allowed for the sandbox (AllowNetworkAccess)" => {
            "red directa permitida para el sandbox (AllowNetworkAccess)"
        }
        "direct network blocked by the sandbox's rules; name lookups still use the shared host resolver, and the block is user-mode unless WFP is enabled" => {
            "red directa bloqueada por las reglas del sandbox; las consultas de nombres siguen usando el resolver compartido del host, y el bloqueo es de modo usuario salvo que WFP esté habilitado"
        }
        "Sandboxie shares the Windows kernel: it is a sandbox, not a virtual machine" => {
            "Sandboxie comparte el núcleo de Windows: es un sandbox, no una máquina virtual"
        }
        "registry writes are virtualized into the box's RegHive; the report names the HKCU/HKLM keys and values the trace or the box hive snapshot saw" => {
            "las escrituras de registro se virtualizan en el RegHive de la caja; el informe nombra las claves y valores HKCU/HKLM que vieron el rastro o la instantánea del hive"
        }
        "services, scheduled tasks and WMI subscriptions are host-level and are not attributed by this backend" => {
            "los servicios, las tareas programadas y las suscripciones WMI son a nivel de host y este backend no las atribuye"
        }
        "reparse points inside the box are recorded but not followed; a file behind one is not reported or copied" => {
            "los puntos de reanálisis dentro de la caja se registran pero no se siguen; un archivo detrás de uno no se informa ni se copia"
        }
        "no process could be tied to the sample; absence of behaviour is not proof of safety" => {
            "no se pudo vincular ningún proceso a la muestra; la ausencia de comportamiento no prueba que sea segura"
        }
        "the jail adds a default-deny rule and the BlockDNS template; queried names are intent evidence, not a contained request" => {
            "el aislamiento añade una regla de denegación por defecto y la plantilla BlockDNS; los nombres consultados son evidencia de intención, no una solicitud contenida"
        }
        "the box RegHive is copied to the run workspace and parsed read-only; it can contain sensitive data, only the first 500 values across the persistence keys are read and names longer than 512 characters are skipped" => {
            "el RegHive de la caja se copia al espacio de trabajo y se analiza en solo lectura; puede contener datos sensibles, solo se leen los primeros 500 valores de las claves de persistencia y se omiten los nombres de más de 512 caracteres"
        }
        "each run used a fresh workspace and a fresh sandbox; a run's evidence stays in its own workspace" => {
            "cada ejecución usó un espacio de trabajo y un sandbox nuevos; la evidencia de una ejecución permanece en su propio espacio de trabajo"
        }
        "behaviors are the union across the campaign; the run numbers show where each was observed, each run's report keeps its own pid and source, and a behavior absent from a run is not proof it cannot happen" => {
            "los comportamientos son la unión de la campaña; los números de ejecución muestran dónde se observó cada uno, el informe de cada ejecución conserva su propio pid y origen, y que un comportamiento falte en una ejecución no prueba que no pueda ocurrir"
        }
        _ => return None,
    })
}

/// Caveats whose wording includes a number, a path or an error; the surrounding
/// sentence is translated and the free text stays as the engine reported it.
fn dynamic_detonation_caveat(caveat: &str) -> Option<String> {
    if let Some(count) = caveat.strip_prefix("malformed UDP entries ignored: ") {
        return Some(format!("entradas UDP malformadas ignoradas: {count}"));
    }
    if let Some(count) = caveat.strip_suffix(" malformed file event(s) were ignored")
        && count.parse::<u64>().is_ok()
    {
        return Some(format!(
            "se ignoraron {count} evento(s) de archivo malformados"
        ));
    }
    if let Some(count) = caveat.strip_prefix("malformed process entries ignored: ") {
        return Some(format!(
            "entradas de proceso malformadas ignoradas: {count}"
        ));
    }
    if let Some(count) = caveat.strip_prefix("malformed connection entries ignored: ") {
        return Some(format!(
            "entradas de conexión malformadas ignoradas: {count}"
        ));
    }
    if let Some(count) = caveat.strip_prefix("malformed list entries ignored: ") {
        return Some(format!("entradas de lista malformadas ignoradas: {count}"));
    }
    if let Some(error) = caveat.strip_prefix("ETW tracing failed: ") {
        return Some(format!("el trazado ETW falló: {error}"));
    }
    if let Some(count) = caveat
        .strip_prefix("ETW events were truncated at the per-type cap; the list keeps ")
        .and_then(|rest| rest.strip_suffix(" events"))
    {
        return Some(format!(
            "los eventos ETW se truncaron en el límite por tipo; la lista conserva {count} eventos"
        ));
    }
    if let Some(count) = caveat.strip_prefix("malformed ETW entries ignored: ") {
        return Some(format!("entradas ETW malformadas ignoradas: {count}"));
    }
    if let Some((count, errors)) = caveat.split_once(" dropped file(s) could not be copied: ")
        && count.parse::<u64>().is_ok()
    {
        return Some(format!(
            "no se pudieron copiar {count} archivo(s) descartado(s): {errors}"
        ));
    }
    if let Some((count, errors)) = caveat.split_once(" created file(s) could not be hashed: ")
        && count.parse::<u64>().is_ok()
    {
        return Some(format!(
            "no se pudieron calcular hashes de {count} archivo(s) creado(s): {errors}"
        ));
    }
    if let Some(count) = caveat
        .strip_suffix(" created file(s) were not copied because the collection cap was reached")
        && count.parse::<u64>().is_ok()
    {
        return Some(format!(
            "no se copiaron {count} archivo(s) creado(s) porque se alcanzó el límite de recopilación"
        ));
    }
    if let Some(count) =
        caveat.strip_suffix(" file(s) were not hashed because the hash budget was reached")
        && count.parse::<u64>().is_ok()
    {
        return Some(format!(
            "no se calcularon hashes de {count} archivo(s) porque se alcanzó el presupuesto de hashing"
        ));
    }
    if let Some(cap) = caveat
        .strip_prefix("a single technique reached the ")
        .and_then(|rest| {
            rest.strip_suffix("-finding cap; additional findings of that technique may be omitted")
        })
    {
        return Some(format!(
            "una sola técnica alcanzó el límite de {cap} hallazgos; pueden omitirse hallazgos adicionales de esa técnica"
        ));
    }
    if let Some(error) = caveat.strip_prefix("collection warning: ") {
        return Some(format!("aviso de recopilación: {error}"));
    }
    if let Some(seconds) = caveat
        .strip_prefix("the sandbox was stopped after ")
        .and_then(|rest| rest.strip_suffix(" s without a final report"))
    {
        return Some(format!(
            "el sandbox se detuvo después de {seconds} s sin un informe final"
        ));
    }
    if let Some(path) = caveat
        .strip_prefix("the box is kept at ")
        .and_then(|rest| rest.strip_suffix(" until it is deleted"))
    {
        return Some(format!(
            "la caja se conserva en {path} hasta que se elimine"
        ));
    }
    if let Some(error) = caveat.strip_prefix("the box RegHive could not be parsed: ") {
        return Some(format!(
            "no se pudo analizar el RegHive de la caja: {error}"
        ));
    }
    if let Some(error) = caveat
        .strip_prefix("the box RegHive before the sample could not be read (")
        .and_then(|rest| rest.split_once("); every value in the snapshot counts as changed"))
        .map(|(error, _)| error)
    {
        return Some(format!(
            "no se pudo leer el RegHive de la caja antes de la muestra ({error}); cada valor de la instantánea cuenta como modificado"
        ));
    }
    if let Some(plan) = caveat
        .strip_prefix("run plan: ")
        .and_then(|rest| {
            rest.split_once("; later runs last longer to catch a payload that waits before acting")
        })
        .map(|(plan, _)| plan)
    {
        return Some(format!(
            "plan de ejecución: {}; las ejecuciones posteriores duran más para detectar una carga que espera antes de actuar",
            plan.replace("run ", "ejecución ")
        ));
    }
    if let Some((failed, total)) = caveat.split_once(" of ").and_then(|(failed, rest)| {
        rest.strip_suffix(" runs failed; their errors are listed and they contributed no evidence")
            .map(|total| (failed, total))
    }) && failed.parse::<u64>().is_ok()
        && total.parse::<u64>().is_ok()
    {
        return Some(format!(
            "{failed} de {total} ejecuciones fallaron; sus errores se listan y no aportaron evidencia"
        ));
    }
    if let Some(rest) = caveat.strip_prefix("the sample process exited after ")
        && let Some((millis, tail)) = rest.split_once(" ms")
    {
        if tail.is_empty() {
            return Some(format!(
                "el proceso de la muestra terminó después de {millis} ms"
            ));
        }
        if let Some(code_part) = tail.strip_prefix(" with code ") {
            if let Some((code, hint)) = code_part.split_once(" (") {
                let hint = hint.strip_suffix(')').unwrap_or(hint);
                let hint = match hint {
                    "a DLL it needs is not present in the sandbox" => {
                        "una DLL que necesita no está presente en el sandbox"
                    }
                    "an entry point it needs is missing" => {
                        "falta un punto de entrada que necesita"
                    }
                    "the image is for another architecture or is corrupted" => {
                        "la imagen es para otra arquitectura o está dañada"
                    }
                    "it crashed with an access violation" => "se cerró con una violación de acceso",
                    "a DLL it needs could not initialize" => {
                        "una DLL que necesita no pudo inicializarse"
                    }
                    "the image is not a valid Windows application" => {
                        "la imagen no es una aplicación Windows válida"
                    }
                    _ => hint,
                };
                return Some(format!(
                    "el proceso de la muestra terminó después de {millis} ms con código {code} ({hint})"
                ));
            }
            return Some(format!(
                "el proceso de la muestra terminó después de {millis} ms con código {code_part}"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use vcd_core::Coverage;

    #[test]
    fn update_labels_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };
        assert_eq!(en.check_updates(), "Check for updates");
        assert_eq!(es.check_updates(), "Buscar actualización");
        assert_eq!(en.update_checking(), "Checking for updates…");
        assert_eq!(es.update_checking(), "Buscando actualización…");
        assert_eq!(en.update_up_to_date("0.12.0"), "Up to date (v0.12.0)");
        assert_eq!(es.update_up_to_date("0.12.0"), "Actualizado (v0.12.0)");
        assert_eq!(en.update_available("0.12.1"), "Update available: v0.12.1");
        assert_eq!(
            es.update_available("0.12.1"),
            "Actualización disponible: v0.12.1"
        );
        assert_eq!(en.update_downloading(), "Downloading update…");
        assert_eq!(es.update_downloading(), "Descargando actualización…");
        assert_eq!(en.update_downloaded(), "Update downloaded");
        assert_eq!(es.update_downloaded(), "Actualización descargada");
        assert_eq!(en.update_prompt_title(), "Update available");
        assert_eq!(es.update_prompt_title(), "Actualización disponible");
        assert_eq!(
            en.update_prompt_body("0.12.0", "0.12.1"),
            "A new version is available: v0.12.1 (you have v0.12.0). Do you want to download and install the update now?"
        );
        assert_eq!(
            es.update_prompt_body("0.12.0", "0.12.1"),
            "Hay una nueva versión disponible: v0.12.1 (tienes v0.12.0). ¿Quieres descargar e instalar la actualización ahora?"
        );
        assert_eq!(en.update_prompt_accept(), "Download and install");
        assert_eq!(es.update_prompt_accept(), "Descargar e instalar");
        assert_eq!(
            en.update_prompt_note(),
            "The verified installer will open and restart the app."
        );
        assert_eq!(
            es.update_prompt_note(),
            "Se abrirá el instalador verificado y reiniciará la aplicación."
        );
        assert_eq!(
            en.update_prompt_note_portable(),
            "The verified portable executable will replace the running app and restart it."
        );
        assert_eq!(
            es.update_prompt_note_portable(),
            "El ejecutable portable verificado reemplazará a la aplicación en ejecución y la reiniciará."
        );
        assert_eq!(en.update_failed("x"), "Update error: x");
        assert_eq!(es.update_failed("x"), "Error de actualización: x");
        assert_eq!(en.update_installer_opened(), "The installer opened.");
        assert_eq!(es.update_installer_opened(), "Se abrió el instalador.");
    }

    #[test]
    fn the_sandboxie_offer_is_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert_eq!(en.install_sandboxie(), "Install Sandboxie-Plus…");
        assert_eq!(es.install_sandboxie(), "Instalar Sandboxie-Plus…");
        assert_ne!(en.installing_sandboxie(), es.installing_sandboxie());
        assert!(en.sandboxie_install_hint().contains("PowerShell"));
        assert!(es.sandboxie_install_hint().contains("PowerShell"));
        assert!(en.sandboxie_install_hint().contains("kernel driver"));
        assert!(es.sandboxie_install_hint().contains("driver de kernel"));
        assert!(en.sandboxie_install_hint().contains("kernel"));
        assert!(es.sandboxie_install_hint().contains("driver"));
    }

    #[test]
    fn the_analysis_sections_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert_eq!(en.analysis_title(), "File analysis");
        assert_eq!(es.analysis_title(), "Análisis del archivo");
        assert_eq!(en.file_details_title(), "File details");
        assert_eq!(es.file_details_title(), "Datos del archivo");
        assert_eq!(en.engines_title(), "Engines");
        assert_eq!(es.engines_title(), "Motores");
    }

    #[test]
    fn the_engine_labels_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert_eq!(en.engine_name("defender"), "Windows Defender");
        assert_eq!(es.engine_name("content-type"), "Tipo de contenido");
        assert_eq!(en.engine_status(&EngineStatus::Completed), "Completed");
        assert_eq!(
            es.engine_status(&EngineStatus::Skipped {
                reason: "not a PE image".into()
            }),
            "Omitido"
        );
        assert_eq!(es.engine_coverage_complete(), "Cobertura completa");
        assert_eq!(es.engine_fact_label("rules"), "Reglas");
        assert_eq!(
            es.engine_fact_value("mode", "libclamav (in-process)"),
            "libclamav (en proceso)"
        );
        assert!(
            es.engine_fact_value("result", "Scanning x found no threats.")
                .contains("no se encontraron")
        );
        assert_eq!(es.severity_label(Severity::Suspicious), "Sospechoso");

        let skipped = EngineReport {
            engine: "pe-structure".into(),
            status: EngineStatus::Skipped {
                reason: "not a PE image".into(),
            },
            detections: Vec::new(),
            facts: Vec::new(),
            coverage: Coverage::None {
                reason: "not a PE image".into(),
            },
            duration_ms: 0,
        };
        assert!(es.engine_summary(&skipped).contains("no es una imagen PE"));
    }

    #[test]
    fn the_json_actions_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert_eq!(en.open_json(), "Open JSON");
        assert_eq!(es.open_json(), "Abrir JSON");
        assert_eq!(en.export_combined_json(), "Export combined JSON");
        assert_eq!(es.export_combined_json(), "Exportar JSON conjunto");
        assert_eq!(en.export_all_json(), "Export all JSON");
        assert_eq!(es.export_all_json(), "Exportar JSON de todos");
        assert_eq!(en.saved_to(), "Saved to");
        assert_eq!(es.saved_to(), "Guardado en");
        assert_ne!(en.detonation_empty(), es.detonation_empty());
    }

    #[test]
    fn the_dns_query_labels_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert!(en.dns_queries(3).contains("DNS queries (3)"));
        assert!(es.dns_queries(3).contains("Consultas DNS (3)"));
        assert_ne!(en.dns_queries_note(), es.dns_queries_note());
    }

    #[test]
    fn the_behavior_labels_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };

        assert!(en.behavior(3).contains("observed behavior"));
        assert!(es.behavior(3).contains("comportamiento observado"));
        assert_ne!(en.behavior_note(), es.behavior_note());
        assert_ne!(en.behavior_intro(), es.behavior_intro());
        assert!(en.processing_file("a.exe").contains("Processing"));
        assert!(es.processing_file("a.exe").contains("Procesando"));
        assert_eq!(en.behavior_category("T1003.001"), "Credentials");
        assert_eq!(es.behavior_category("T1003.001"), "Credenciales");
        assert_eq!(es.behavior_category("T1071"), "Red");
        assert_eq!(en.behavior_category("T1014"), "Defense evasion");
        assert!(es.behavior_description("T1486").contains("ransomware"));
        assert_ne!(en.malware_kinds_title(), es.malware_kinds_title());
        assert_eq!(en.malware_kind("ransomware"), "ransomware");
        assert_eq!(es.malware_kind("worm"), "gusano");
        assert_ne!(en.malware_kinds_note(), es.malware_kinds_note());
        assert!(en.behavior_description("T1071").contains("direct IP"));
        assert!(en.behavior_description("T1543.003").contains("driver"));
        assert!(es.behavior_description("T1014").contains("driver"));
        assert_ne!(
            en.behavior_description("T1547.001"),
            es.behavior_description("T1547.001")
        );
    }

    #[test]
    fn every_behavior_technique_has_a_specific_description() {
        let strings = Strings { lang: Lang::En };
        let fallback = strings.behavior_description("T9999");
        let credential_fallback = strings.behavior_description("T1003.999");
        let proxy_fallback = strings.behavior_description("T1218.999");
        for technique in [
            "T1486",
            "T1485",
            "T1547.001",
            "T1547.004",
            "T1546.012",
            "T1546.015",
            "T1543.003",
            "T1014",
            "T1564.004",
            "T1053.005",
            "T1546.003",
            "T1003.001",
            "T1003.002",
            "T1003.003",
            "T1555.003",
            "T1555.004",
            "T1033",
            "T1087",
            "T1018",
            "T1482",
            "T1082",
            "T1057",
            "T1049",
            "T1016",
            "T1021.001",
            "T1021.002",
            "T1021.006",
            "T1570",
            "T1562.001",
            "T1562.002",
            "T1562.004",
            "T1490",
            "T1070.001",
            "T1105",
            "T1129",
            "T1140",
            "T1197",
            "T1047",
            "T1059.001",
            "T1059.005",
            "T1204.002",
            "T1568.002",
            "T1071",
            "T1071.004",
            "T1218.004",
            "T1218.005",
            "T1218.007",
            "T1218.009",
            "T1218.010",
            "T1218.011",
            "T1546.007",
            "T1546.010",
            "T1547.005",
            "T1036.005",
        ] {
            let description = strings.behavior_description(technique);
            assert!(
                description != fallback
                    && description != credential_fallback
                    && description != proxy_fallback,
                "{technique} lacks a specific description"
            );
        }
    }

    #[test]
    fn every_language_produces_every_verdict() {
        for lang in [Lang::En, Lang::Es] {
            let strings = Strings { lang };
            for verdict in [
                Verdict::Malicious,
                Verdict::Suspicious,
                Verdict::Undetected,
                Verdict::Inconclusive,
                Verdict::Unknown,
            ] {
                assert!(
                    !strings.verdict(verdict).is_empty(),
                    "{verdict:?} in {lang:?}"
                );
            }
            assert_eq!(
                strings.verdict(Verdict::Undetected),
                match lang {
                    Lang::En => "UNDETECTED",
                    Lang::Es => "NO DETECTADO",
                }
            );
        }
    }

    #[test]
    fn the_summary_is_translated_not_just_formatted() {
        let summary = Summary {
            files: 3,
            malicious: 1,
            suspicious: 0,
            undetected: 2,
            inconclusive: 0,
            unknown: 0,
            errors: 0,
            duration_ms: 1_500,
        };

        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };
        assert!(en.summary(&summary, 1.5).contains("3 files"));
        assert!(es.summary(&summary, 1.5).contains("3 archivos"));
        assert_ne!(en.summary(&summary, 1.5), es.summary(&summary, 1.5));
    }

    #[test]
    fn the_campaign_labels_are_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };
        assert_ne!(en.runs_label(), es.runs_label());
        assert_ne!(en.runs_hint(), es.runs_hint());
        assert_ne!(en.campaign_title(2), es.campaign_title(2));
        assert!(en.campaign_summary(1, 2, 1, 3.5).contains("1/2"));
        assert!(es.campaign_summary(1, 2, 1, 3.5).contains("1/2"));
        assert!(en.campaign_failed(1, "boom").contains("Run 1"));
        assert!(es.campaign_failed(1, "boom").contains("corrida 1"));
        assert!(
            en.campaign_run_line(2, false, true, 1.5, 0)
                .contains("not executed")
        );
        assert!(
            es.campaign_run_line(2, false, true, 1.5, 0)
                .contains("no ejecutada")
        );
        assert_eq!(en.campaign_run_details(3), "Run 3 details");
        assert_eq!(es.campaign_run_details(3), "Detalle de la corrida 3");
        assert_ne!(
            en.windows_sandbox_missing_hint(),
            es.windows_sandbox_missing_hint()
        );
    }

    #[test]
    fn the_run_summary_is_translated() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };
        assert!(en.run_summary(1, 2, 3, 4).contains("process"));
        assert!(es.run_summary(1, 2, 3, 4).contains("proceso"));
        assert!(en.run_summary_dropped(2).contains("2 file"));
        assert!(es.run_summary_dropped(2).contains("2 archivo"));
        assert!(
            es.run_summary(1, 1, 1, 1)
                .contains("1 archivo creado o modificado")
        );
        assert!(es.run_summary_dropped(1).contains("1 archivo copiado"));
        assert_ne!(en.run_summary_no_behavior(), es.run_summary_no_behavior());
        assert!(en.run_summary_processes("a.exe").contains("a.exe"));
        assert!(
            es.run_summary_connections("1.2.3.4:443")
                .contains("1.2.3.4:443")
        );
        assert_ne!(en.activity_title(), es.activity_title());
        assert!(
            en.activity_process("a.exe", 7, "a.exe -x")
                .contains("a.exe")
        );
        assert!(es.activity_process("a.exe", 7, "").contains("pid 7"));
        assert!(
            en.activity_connection("1.2.3.4:443", 7, "Established")
                .contains("1.2.3.4:443")
        );
        assert!(es.activity_more(2).contains("2"));
    }

    #[test]
    fn the_phase_five_rules_have_a_category_and_description() {
        let en = Strings { lang: Lang::En };
        let es = Strings { lang: Lang::Es };
        assert_eq!(en.behavior_category("T1046"), "Discovery");
        assert_eq!(es.behavior_category("T1046"), "Descubrimiento");
        assert_eq!(en.behavior_category("T1127.001"), "Execution");
        assert_eq!(en.behavior_category("T1574.002"), "Persistence");
        for technique in [
            "T1046",
            "T1127.001",
            "T1574.002",
            "T1218.003",
            "T1218.008",
            "T1218.012",
        ] {
            assert_ne!(
                en.behavior_description(technique),
                "observed activity",
                "{technique}"
            );
            assert_ne!(
                es.behavior_description(technique),
                "actividad observada",
                "{technique}"
            );
        }
    }
}

#[cfg(test)]
mod engine_card_probes {
    use super::*;
    use vcd_core::{Coverage, Detection, EngineReport, EngineStatus};

    fn es() -> Strings {
        Strings { lang: Lang::Es }
    }

    fn en() -> Strings {
        Strings { lang: Lang::En }
    }

    fn report(status: EngineStatus, detections: Vec<Detection>) -> EngineReport {
        EngineReport {
            engine: "defender".into(),
            status,
            detections,
            facts: Vec::new(),
            coverage: Coverage::Complete,
            duration_ms: 5,
        }
    }

    fn detection() -> Detection {
        Detection {
            name: "x".into(),
            severity: Severity::Malicious,
            detail: "d".into(),
        }
    }

    #[test]
    fn known_engine_values_are_translated_in_spanish() {
        let es = es();
        assert_eq!(
            es.engine_fact_value(
                "caveat",
                "Defender may answer from its scan cache, and excluded paths are invisible without admin rights"
            ),
            "Defender puede responder desde su caché; las rutas excluidas no son visibles sin permisos de administrador"
        );
        assert_eq!(
            es.engine_fact_value("mode", "libclamav (in-process)"),
            "libclamav (en proceso)"
        );
        assert_eq!(
            es.engine_fact_value("mode", "clamscan (database loaded per file)"),
            "clamscan (base cargada por archivo)"
        );
        assert_ne!(
            es.engine_fact_value("mode", "clamd (database loaded once)"),
            "clamd (database loaded once)"
        );
        assert_eq!(
            es.engine_fact_value("daemon", "single-file scan: clamscan, no daemon startup"),
            "análisis de un solo archivo: clamscan, sin daemon"
        );
        assert_eq!(
            es.engine_fact_value("signatures", "0 detection(s) reported by ClamAV"),
            "0 detecciones reportadas por ClamAV"
        );
        assert_ne!(
            es.engine_fact_value("signatures", "2 detection(s) reported by ClamAV"),
            "2 detection(s) reported by ClamAV"
        );
        assert_eq!(es.engine_fact_label("scope"), "Alcance");
        assert_eq!(es.engine_fact_label("machine"), "Arquitectura");
        assert_eq!(es.engine_fact_label("import dlls"), "DLLs importadas");
        assert_eq!(
            es.engine_fact_value(
                "scope",
                "PE headers, import table, section entropy from bounded samples"
            ),
            "cabeceras PE, tabla de importaciones y entropía de secciones sobre muestras acotadas"
        );
        assert_eq!(es.engine_fact_value("imports", "none"), "ninguna");
        assert_eq!(es.engine_fact_value("imports", "5 DLLs"), "5 DLL");
        assert_eq!(es.engine_fact_value("imports truncated", "yes"), "sí");
        assert_eq!(
            es.engine_fact_value("entropy max", "7.85 in '.text' over 262144 bytes"),
            "7.85 en «.text» sobre 262144 bytes"
        );
    }

    #[test]
    fn known_detonation_caveats_are_translated() {
        let es = es();
        assert_eq!(
            es.detonation_caveat(
                "files are found by a snapshot and are not attributed to a process"
            ),
            "los archivos se encuentran mediante una instantánea y no se atribuyen a un proceso"
        );
        assert_eq!(es.detonation_caveat("networking enabled"), "red habilitada");
        assert_eq!(
            es.detonation_caveat("malformed UDP entries ignored: 3"),
            "entradas UDP malformadas ignoradas: 3"
        );
        assert_eq!(
            es.detonation_caveat("ETW tracing failed: boom"),
            "el trazado ETW falló: boom"
        );
        assert_eq!(
            es.detonation_caveat("the sample process exited after 1200 ms with code 5"),
            "el proceso de la muestra terminó después de 1200 ms con código 5"
        );
        assert_eq!(
            es.detonation_caveat(
                "3 of 4 runs failed; their errors are listed and they contributed no evidence"
            ),
            "3 de 4 ejecuciones fallaron; sus errores se listan y no aportaron evidencia"
        );
        assert_eq!(
            es.detonation_caveat(
                "run plan: run 1: 10 s, run 2: 20 s; later runs last longer to catch a payload that waits before acting"
            ),
            "plan de ejecución: ejecución 1: 10 s, ejecución 2: 20 s; las ejecuciones posteriores duran más para detectar una carga que espera antes de actuar"
        );
        assert_eq!(
            es.detonation_caveat(
                "the sample process exited after 40 ms with code -1073741819 (it crashed with an access violation)"
            ),
            "el proceso de la muestra terminó después de 40 ms con código -1073741819 (se cerró con una violación de acceso)"
        );
        assert_eq!(es.detonation_caveat("new caveat"), "new caveat");
        assert_eq!(
            en().detonation_caveat("networking enabled"),
            "networking enabled"
        );
    }

    #[test]
    fn unknown_values_stay_raw_and_reason_punctuation_is_kept() {
        let es = es();
        assert_eq!(es.engine_name("new-engine"), "new-engine");
        assert_eq!(es.engine_fact_label("new fact"), "new fact");
        assert_eq!(es.engine_fact_value("machine", "x86-64"), "x86-64");
        assert_eq!(
            es.engine_fact_value("caveat", "changed caveat"),
            "changed caveat"
        );
        assert_eq!(
            es.engine_reason("engine limit reached."),
            "engine limit reached."
        );
        assert_eq!(es.engine_reason("not a PE image"), "no es una imagen PE");
    }

    #[test]
    fn summaries_and_statuses_cover_both_languages() {
        let (en, es) = (en(), es());
        assert_eq!(
            en.engine_summary(&report(EngineStatus::Completed, Vec::new())),
            "No detections."
        );
        assert_eq!(
            es.engine_summary(&report(EngineStatus::Completed, Vec::new())),
            "Sin detecciones."
        );
        assert_eq!(
            en.engine_summary(&report(
                EngineStatus::Completed,
                vec![detection(), detection()]
            )),
            "2 detection(s)."
        );
        assert_eq!(
            es.engine_summary(&report(
                EngineStatus::Completed,
                vec![detection(), detection()]
            )),
            "2 detección(es)."
        );
        assert_eq!(
            en.engine_summary(&report(
                EngineStatus::Skipped {
                    reason: "not a PE image".into()
                },
                Vec::new()
            )),
            "Skipped: not a PE image."
        );
        assert_eq!(
            es.engine_summary(&report(
                EngineStatus::Skipped {
                    reason: "not a PE image".into()
                },
                Vec::new()
            )),
            "Omitido: no es una imagen PE."
        );
        assert_eq!(
            en.engine_summary(&report(
                EngineStatus::Unavailable {
                    hint: "install".into()
                },
                Vec::new()
            )),
            "Unavailable: install"
        );
        assert_eq!(
            es.engine_summary(&report(
                EngineStatus::Unavailable {
                    hint: "install".into()
                },
                Vec::new()
            )),
            "No disponible: install"
        );
        assert_eq!(
            en.engine_summary(&report(
                EngineStatus::Failed {
                    error: "boom".into()
                },
                Vec::new()
            )),
            "Failed: boom"
        );
        assert_eq!(
            es.engine_summary(&report(
                EngineStatus::Failed {
                    error: "boom".into()
                },
                Vec::new()
            )),
            "Falló: boom"
        );
        assert_eq!(
            es.engine_status(&EngineStatus::Skipped { reason: "x".into() }),
            "Omitido"
        );
        assert_eq!(
            es.engine_status(&EngineStatus::Failed { error: "x".into() }),
            "Fallido"
        );
        assert_eq!(
            es.engine_status(&EngineStatus::Unavailable { hint: "x".into() }),
            "No disponible"
        );
    }
}
