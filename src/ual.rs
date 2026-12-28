//! User Access Logging (UAL): which clients used which server roles, on Windows Server 2012+.
//!
//! `%SystemRoot%\System32\LogFiles\Sum` holds ESE databases: `Current.mdb` (this year),
//! `{GUID}.mdb` (one per earlier year) and `SystemIdentity.mdb`. A client database has
//!
//! * `CLIENTS`: per role, tenant, client address and user, the year's total accesses, the first
//!   (`InsertDate`) and last (`LastAccess`) access, and per-day counts (`Day1`..`Day366`);
//! * `ROLE_ACCESS`: when each role was first and last used;
//! * `DNS`: host names the server resolved clients to;
//! * `VIRTUALMACHINES`: guests the host ran;
//!
//! and `SystemIdentity.mdb` has `SYSTEM_IDENTITY` (the server itself), `ROLE_IDS` (role GUID to
//! product and role name) and `CHAINED_DATABASES` (which file holds which year).
//!
//! UAL stores Win32 `FILETIME`s in its `DateTime` columns, not the OLE dates ESE defines (see
//! [`crate::EseDateTime`]), so every time here is read with [`crate::EseDateTime::filetime`].
//! Long-text values carry a leading byte before their UTF-16 text, which
//! [`crate::ese::column::bytes_to_string`] handles.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::{dictionary, prelude::*};

use crate::ese::db::{EseDb, Row};
use crate::ese::log::replay::{
    Logged, Options as Replaying, held_deletes, lost_deletes, mark_record,
    problems as log_problems, recover, removed, unreadable_deletes,
};

/// The ForensicArtifacts definition of the UAL databases, which this parser reads.
pub const DEFINITION: &str = "WindowsUserAccessLogging";
/// Registration id of [`UalParserFactory`].
pub const PARSER_ID: &str = "windows.ual";

/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOB: &str = "Windows/System32/LogFiles/Sum/*.mdb";

/// The tables this parser reads, in the order it emits them.
pub const TABLES: [&str; 7] = [
    "SYSTEM_IDENTITY",
    "ROLE_IDS",
    "CHAINED_DATABASES",
    "ROLE_ACCESS",
    "CLIENTS",
    "DNS",
    "VIRTUALMACHINES",
];

/// A role's names, from `ROLE_IDS`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleName {
    pub product: Option<String>,
    pub role: Option<String>,
}

/// A GUID column as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
fn guid(row: &Row, column: &str) -> Option<String> {
    row.get(column)
        .filter(|v| v.as_guid().is_some())
        .map(|v| v.to_string())
}

/// A `DateTime` column read as the `FILETIME` UAL stores, with its raw value.
fn filetime(row: &Row, column: &str) -> (Option<u64>, Option<ForensicTimestamp>) {
    match row.get(column).and_then(|v| v.as_ese_datetime()) {
        Some(dt) => (Some(dt.raw()), dt.filetime()),
        None => (None, None),
    }
}

/// `CLIENTS.Address`: 4 bytes are an IPv4 address, 16 an IPv6 one; anything else isn't decoded.
pub fn decode_address(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            let v6 = std::net::Ipv6Addr::from(octets);
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            })
        }
        _ => None,
    }
}

/// `ROLE_IDS` of a `SystemIdentity.mdb`, by role GUID.
pub fn role_names(db: &EseDb) -> BTreeMap<String, RoleName> {
    let Ok(table) = db.table("ROLE_IDS") else {
        return BTreeMap::new();
    };
    table
        .iter_rows()
        .filter_map(|row| {
            Some((
                guid(&row, "RoleGuid")?,
                RoleName {
                    product: row.get_str("ProductName"),
                    role: row.get_str("RoleName"),
                },
            ))
        })
        .collect()
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
    definition: Option<&'static str>,
    roles: &'a BTreeMap<String, RoleName>,
}

impl Context<'_> {
    fn record(&self, provenance: ProvenanceId, table: &'static str) -> ForensicData {
        let mut data =
            ForensicData::new(self.host, Artifact::from(WindowsArtifacts::UAL), provenance);
        data.set("ual.table", table);
        data.set("ual.database", self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        if let Some(definition) = self.definition {
            data.set(dictionary::ARTIFACT_DEFINITION, definition);
        }
        data
    }

    /// The error for what could not be read of `what`, so it never just looks absent.
    fn lost(&self, note: IncompleteScan, what: &str) -> ForensicError {
        note.into_error("UAL", &format!("{}: {what}", self.path))
    }

    fn set_role(&self, data: &mut ForensicData, row: &Row) {
        let Some(role) = guid(row, "RoleGuid") else {
            return;
        };
        if let Some(names) = self.roles.get(&role) {
            if let Some(name) = &names.role {
                data.set("ual.role_name", name.clone());
            }
            if let Some(product) = &names.product {
                data.set("ual.product", product.clone());
            }
        }
        data.set("ual.role_guid", role);
    }
}

fn set_time(
    data: &mut ForensicData,
    field: &'static str,
    row: &Row,
    column: &str,
) -> Option<ForensicTimestamp> {
    let (raw, ts) = filetime(row, column);
    if let Some(raw) = raw {
        data.insert(Text::Owned(format!("{field}_raw")), Field::U64(raw));
    }
    if let Some(ts) = ts {
        data.set(field, ts);
    }
    ts
}

fn set_text(data: &mut ForensicData, field: &'static str, row: &Row, column: &str) {
    if let Some(text) = row.get_str(column) {
        data.set(field, text);
    }
}

fn set_int(data: &mut ForensicData, field: &'static str, row: &Row, column: &str) {
    if let Some(v) = row.get_i64(column) {
        data.set(field, v);
    }
}

fn fill_clients(context: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-client-access");
    context.set_role(data, row);
    if let Some(tenant) = guid(row, "TenantId") {
        data.set("ual.tenant_id", tenant);
    }
    set_int(data, "ual.total_accesses", row, "TotalAccesses");
    // The year's first access from this client, user and role: a real access, on every row.
    if let Some(ts) = set_time(data, "ual.insert_date", row, "InsertDate") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_time(data, "ual.last_access", row, "LastAccess");
    if let Some(bytes) = row.get_bytes("Address") {
        data.set(
            "ual.address_raw",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        );
        if let Some(address) = decode_address(bytes) {
            data.set(dictionary::SOURCE_ADDRESS, address);
        }
    }
    // As stored: `DOMAIN\user`, never split or normalized.
    set_text(data, dictionary::USER_NAME, row, "AuthenticatedUserName");
    set_text(data, "ual.client_name", row, "ClientName");
    let days: Vec<Text> = (1..=366)
        .filter_map(|day| {
            let count = row.get_i64(&format!("Day{day}"))?;
            (count != 0).then(|| Text::Owned(format!("{day}:{count}")))
        })
        .collect();
    if !days.is_empty() {
        // Day of the database's year and that day's accesses, as stored.
        data.insert(Text::Borrowed("ual.daily_accesses"), Field::Array(days));
    }
}

fn fill_role_access(context: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-role-access");
    context.set_role(data, row);
    if let Some(ts) = set_time(data, "ual.first_seen", row, "FirstSeen") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_time(data, "ual.last_seen", row, "LastSeen");
}

fn fill_dns(_: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-dns");
    if let Some(ts) = set_time(data, "ual.last_seen", row, "LastSeen") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_text(data, dictionary::SOURCE_ADDRESS, row, "Address");
    set_text(data, "ual.host_name", row, "HostName");
}

fn fill_virtual_machines(_: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-virtual-machine");
    if let Some(vm) = guid(row, "VmGuid") {
        data.set("ual.vm_guid", vm);
    }
    if let Some(bios) = guid(row, "BIOSGuid") {
        data.set("ual.bios_guid", bios);
    }
    if let Some(ts) = set_time(data, "ual.creation_time", row, "CreationTime") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_time(data, "ual.last_seen_active", row, "LastSeenActive");
    set_text(data, "ual.serial_number", row, "SerialNumber");
}

fn fill_system_identity(_: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-system-identity");
    if let Some(ts) = set_time(data, "ual.creation_time", row, "CreationTime") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_text(data, dictionary::HOST_HOSTNAME, row, "SystemDNSHostName");
    set_text(data, "ual.domain", row, "SystemDomainName");
    set_text(data, "ual.manufacturer", row, "SystemManufacturer");
    set_text(data, "ual.product_name", row, "SystemProductName");
    set_text(data, "ual.smbios_uuid", row, "SystemSMBIOSUUID");
    set_text(data, "ual.serial_number", row, "SystemSerialNumber");
    set_text(data, "ual.os_serial_number", row, "OSSerialNumber");
    // Text as UAL wrote it; not a time this parser reads.
    set_text(data, "ual.os_last_boot_up_time", row, "OSLastBootUpTime");
    set_int(data, "ual.os_major", row, "OSMajor");
    set_int(data, "ual.os_minor", row, "OSMinor");
    set_int(data, "ual.os_build", row, "OSBuildNumber");
    set_int(data, "ual.os_product_type", row, "OSProductType");
    set_int(data, "ual.maximum_memory", row, "MaximumMemory");
}

fn fill_role_ids(_: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-role");
    if let Some(role) = guid(row, "RoleGuid") {
        data.set("ual.role_guid", role);
    }
    set_text(data, "ual.role_name", row, "RoleName");
    set_text(data, "ual.product", row, "ProductName");
}

fn fill_chained(_: &Context<'_>, data: &mut ForensicData, row: &Row) {
    data.set(dictionary::EVENT_ACTION, "ual-chained-database");
    set_int(data, "ual.year", row, "Year");
    set_text(data, "ual.file_name", row, "FileName");
}

type Fill = fn(&Context<'_>, &mut ForensicData, &Row);

/// How each table of [`TABLES`] is read, in the order it is emitted.
const FILLS: [(&str, Fill); 7] = [
    ("SYSTEM_IDENTITY", fill_system_identity),
    ("ROLE_IDS", fill_role_ids),
    ("CHAINED_DATABASES", fill_chained),
    ("ROLE_ACCESS", fill_role_access),
    ("CLIENTS", fill_clients),
    ("DNS", fill_dns),
    ("VIRTUALMACHINES", fill_virtual_machines),
];

/// Emits every record of one UAL database: its rows, then the rows a committed delete in its
/// logs removed. `true` once the run wants no more.
fn database_records(
    db: &EseDb,
    logs: &ForensicResult<Option<Logged>>,
    context: &Context<'_>,
    said: Vec<ForensicError>,
    mint: &mut dyn FnMut(Recovery) -> ProvenanceId,
    out: &mut dyn ParserOutput,
) -> bool {
    for e in said {
        if out.emit(Err(e)).is_stop() {
            return true;
        }
    }
    if let Some(note) = db.catalog_incomplete() {
        if out.emit(Err(context.lost(note, "catalog"))).is_stop() {
            return true;
        }
    }
    let logs = logs.as_ref().ok().and_then(Option::as_ref);
    for (table, fill) in FILLS {
        // A UAL database holds only some of the tables: absence is not an error.
        let Ok(handle) = db.table(table) else {
            continue;
        };
        let mut rows = handle.iter_rows();
        while let Some(row) = rows.next() {
            let replayed = logs
                .zip(rows.current_page())
                .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
            let recovery = match replayed {
                true => Recovery::LogReplayed,
                false => Recovery::Allocated,
            };
            let mut data = context.record(mint(recovery), table);
            fill(context, &mut data, &row);
            if out.emit(Ok(data)).is_stop() {
                return true;
            }
        }
        if let Some(note) = rows.incomplete_scan() {
            if out.emit(Err(context.lost(note, table))).is_stop() {
                return true;
            }
        }
    }
    // Deletes are only taken from logs that could be replayed.
    let Some(logs) = logs.filter(|l| l.refused.is_none()) else {
        return false;
    };
    let (mut stopped, mut without, mut unread, mut held) = (false, 0u64, 0u64, 0u64);
    logs.changes(db, &mut |entry| {
        let Some(name) = entry.change.table.as_deref().filter(|_| removed(&entry)) else {
            return;
        };
        let Some(&(table, fill)) = FILLS.iter().find(|(t, _)| name.eq_ignore_ascii_case(t)) else {
            return;
        };
        let Some(version) = entry.before.as_ref() else {
            without += 1;
            return;
        };
        let Some(row) = version.row.as_ref() else {
            unread += 1;
            return;
        };
        if !logs.is_record(&entry) {
            held += 1;
            return;
        }
        if !stopped {
            let mut data = context.record(mint(Recovery::LogReplayed), table);
            fill(context, &mut data, row);
            mark_record(&mut data, &entry, version);
            stopped = out.emit(Ok(data)).is_stop();
        }
    });
    if without > 0 && !stopped {
        stopped = out
            .emit(Err(lost_deletes("UAL", context.path, without)))
            .is_stop();
    }
    if held > 0 && !stopped {
        stopped = out
            .emit(Err(held_deletes("UAL", context.path, held)))
            .is_stop();
    }
    if unread > 0 && !stopped {
        stopped = out
            .emit(Err(unreadable_deletes("UAL", context.path, unread)))
            .is_stop();
    }
    stopped
}

/// The database at `path` as its logs leave it.
fn open_ual(
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    replay: Replaying,
) -> ForensicResult<(EseDb, ForensicResult<Option<Logged>>)> {
    let db = fs
        .open(path)
        .and_then(EseDb::from_virtual_file)
        .map_err(|e| e.with_path(FPathBuf::from(path.as_str())))?;
    Ok(recover(db, fs, path, replay))
}

fn folder_of(path: &FPathBuf) -> String {
    path.as_path()
        .parent()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default()
}

/// Whether the file at `path` carries the ESE file-header signature (`0x89ABCDEF` at offset 4).
fn is_ese(fs: &dyn FileSystem, path: &FPath) -> ForensicResult<bool> {
    let mut file = fs.open(path)?;
    let mut head = [0u8; 8];
    match std::io::Read::read_exact(&mut file, &mut head) {
        Ok(()) => Ok(head[4..8] == crate::ese::header::ESE_HEADER_SIGNATURE.to_le_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(ForensicError::io_error_with_source(
            e,
            format!("{PARSER_ID}: reading {path}"),
        )),
    }
}

fn has_definition(ctx: &ParseContext<'_>) -> bool {
    ctx.sources()
        .catalog()
        .is_some_and(|catalog| catalog.get(DEFINITION).is_some())
}

/// The UAL databases of a source, as the parser finds them, and what kept the search from being
/// whole.
pub fn locate_databases(
    ctx: &ParseContext<'_>,
) -> ForensicResult<(Vec<FPathBuf>, Vec<ForensicError>)> {
    let fs = ctx.vfs().ok_or_else(|| {
        ForensicError::missing_data(
            "FileSystem source required",
            CompactString::const_new(PARSER_ID),
        )
    })?;
    let (files, problems) = located(ctx, fs.as_ref())?;
    Ok((files.into_iter().map(|(path, _)| path).collect(), problems))
}

type Located = (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>);

fn located(ctx: &ParseContext<'_>, fs: &dyn FileSystem) -> ForensicResult<Located> {
    let mut problems = Vec::new();
    let found: Vec<(FPathBuf, FoundBy)> = if has_definition(ctx) {
        let located = ctx.locate_artifact_files(&[DEFINITION])?;
        problems.extend(located.errors);
        problems.extend(located.unresolved.into_iter().map(|u| {
            ForensicError::other(
                "catalog",
                format!(
                    "{DEFINITION}: source {:?} was not searched: {}",
                    u.source, u.reason
                ),
            )
        }));
        located
            .files
            .into_iter()
            .map(|f| (f.path, f.found_by))
            .collect()
    } else {
        let mut found = fs.glob(BUILTIN_GLOB)?;
        found.sort();
        found.into_iter().map(|p| (p, FoundBy::Location)).collect()
    };
    // `*.mdb` by name alone also matches Access databases: only an ESE file is a candidate.
    let mut files = Vec::with_capacity(found.len());
    for (path, found_by) in found {
        if found_by == FoundBy::FileName {
            match is_ese(fs, path.as_path()) {
                Ok(true) => {}
                Ok(false) => {
                    debug!(
                        "{PARSER_ID}: {path} is named like a UAL database but isn't ESE, skipping"
                    );
                    continue;
                }
                Err(e) => {
                    problems.push(e.with_path(path.clone()));
                    continue;
                }
            }
        }
        files.push((path, found_by));
    }
    Ok((files, problems))
}

/// [`ArtifactParserFactory`] over `WindowsUserAccessLogging`: one record per row of every UAL
/// table, roles named from the `SystemIdentity.mdb` in the same folder.
pub struct UalParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for UalParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "User Access Logging",
                "Windows Server User Access Logging: client accesses per role, user and address, \
                 role first/last use, DNS, virtual machines and the server's identity",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::UAL)])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl UalParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for UalParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("UalParserFactory"),
            )
        })?;
        let has_definition = has_definition(ctx);
        let (files, problems) = located(ctx, fs.as_ref())?;
        let definition = has_definition.then_some(DEFINITION);

        // Each folder's SystemIdentity.mdb names its roles, so those are read first. One
        // database is held at a time.
        let mut roles: BTreeMap<String, BTreeMap<String, RoleName>> = BTreeMap::new();
        for (path, _) in &files {
            let named = fs
                .open(path.as_path())
                .and_then(EseDb::from_virtual_file)
                .is_ok_and(|db| db.table("ROLE_IDS").is_ok());
            // A database that does not open is said so when its turn comes. Only one that
            // names roles is worth reading through its logs twice.
            if named && let Ok((db, _)) = open_ual(&fs, path.as_path(), self.replay) {
                roles
                    .entry(folder_of(path))
                    .or_default()
                    .extend(role_names(&db));
            }
        }

        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let replay = self.replay;
        let targets: Vec<(FPathBuf, FoundBy, SourceHandle)> = files
            .into_iter()
            .map(|(path, found_by)| {
                let source = ctx.register_source(SourceKey::Path(path.to_string()));
                (path, found_by, source)
            })
            .collect();
        Ok(ParserRun::push(move |out| {
            for problem in problems {
                if out.emit(Err(problem)).is_stop() {
                    return Ok(());
                }
            }
            let empty = BTreeMap::new();
            for (path, found_by, source) in targets {
                if cancellation.is_cancelled() {
                    break;
                }
                let (db, logs) = match open_ual(&fs, path.as_path(), replay) {
                    Ok(opened) => opened,
                    Err(e) => {
                        if out.emit(Err(e)).is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                let path_str = path.to_string();
                let context = Context {
                    host: &host,
                    path: &path_str,
                    found_by,
                    definition,
                    roles: roles.get(&folder_of(&path)).unwrap_or(&empty),
                };
                let mut mint = |recovery| source.mint(acquisition, recovery);
                let said = log_problems(&logs, &db, &fs, "UAL", path.as_path());
                if database_records(&db, &logs, &context, said, &mut mint, out) {
                    break;
                }
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
#[path = "ual_log_tests.rs"]
mod log_tests;
