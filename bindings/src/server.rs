//! Enclave Link Server for Swift: HTTPS is a foreign trait implemented in Swift, everything else
//! runs in the core (crypto §6.9, sync.md §12).

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use zeroenclave_core::link::remote::{PutHeader, Remote};
use zeroenclave_core::link::server as srv;
use zeroenclave_core::link::server::client as cli;
use zeroenclave_core::link::server::entry::open_with_password;
use zeroenclave_core::link::server::keys::LinkKey;
use zeroenclave_core::link::server::packstore::{DeviceInfo, PackStore};
use zeroenclave_core::link::server::zelt::{keys::DeviceSecret, pairing};
use zeroize::Zeroizing;

use crate::{
    PutHeaderResult, RemoteHeaderFile, RemoteObjectInfo, RemoteStore, RemoteStoreError, VaultHandle,
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(uniffi::Record)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// HTTPS requests; nil if there was no answer. Accepts a valid certificate or a pinned key.
#[uniffi::export(with_foreign)]
pub trait ServerTransport: Send + Sync {
    fn post(&self, url: String, body: Vec<u8>, timeout_ms: u64) -> Option<HttpReply>;
}

struct Adapter(Arc<dyn ServerTransport>);

fn reply(r: Option<HttpReply>) -> Option<(u16, Vec<u8>)> {
    r.map(|r| (r.status, r.body))
}

impl cli::Transport for Adapter {
    fn post(&self, url: &str, body: Vec<u8>, t: Duration) -> Option<(u16, Vec<u8>)> {
        reply(self.0.post(url.to_owned(), body, t.as_millis() as u64))
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error, PartialEq, Eq)]
pub enum ServerFailure {
    #[error("the server cannot be reached")]
    Unavailable,
    /// The code is used up or too old, or the device was removed.
    #[error("the server refused this device")]
    Refused,
    #[error("the server asks to wait")]
    Busy,
    #[error("the server has no space left")]
    NoSpace,
    #[error("not a pairing code")]
    NotACode,
    #[error("not a server address")]
    NotAnAddress,
    #[error("wrong password")]
    WrongPassword,
    /// Another device was faster.
    #[error("there is a vault on the server")]
    VaultThere,
    #[error("no vault on the server")]
    NoVault,
    #[error("something went wrong")]
    Failed,
}

impl From<srv::ServerError> for ServerFailure {
    fn from(e: srv::ServerError) -> Self {
        match e {
            srv::ServerError::Unavailable => Self::Unavailable,
            srv::ServerError::Refused => Self::Refused,
            srv::ServerError::Busy => Self::Busy,
            srv::ServerError::NoSpace => Self::NoSpace,
            _ => Self::Failed,
        }
    }
}

impl From<zeroenclave_core::Error> for ServerFailure {
    fn from(e: zeroenclave_core::Error) -> Self {
        match e {
            zeroenclave_core::Error::WrongPassword => Self::WrongPassword,
            _ => Self::Failed,
        }
    }
}

type Outcome<T> = core::result::Result<T, ServerFailure>;

/// What a pairing QR code says. Holds no key.
#[derive(uniffi::Record)]
pub struct ServerPairing {
    pub addresses: Vec<String>,
    /// SHA-256 of the SubjectPublicKeyInfo of accepted self-signed certificates.
    pub pins: Vec<Vec<u8>>,
}

/// Nil if the text is not a pairing code.
#[uniffi::export]
pub fn server_parse_pairing(text: String) -> Option<ServerPairing> {
    pairing::parse(&text).map(|c| ServerPairing {
        pins: c.server.pins.iter().map(|p| p.to_vec()).collect(),
        addresses: c.server.addresses,
    })
}

/// Everything this device needs to find its server again. Belongs into the keychain.
#[derive(uniffi::Record, Clone)]
pub struct ServerAccount {
    pub server_key: Vec<u8>,
    pub addresses: Vec<String>,
    pub pins: Vec<Vec<u8>>,
    pub device_secret: Vec<u8>,
    pub link_key: Vec<u8>,
}

/// This device, as the server's admin page shows it.
#[derive(uniffi::Record)]
pub struct ServerDevice {
    pub model: String,
    pub name: Option<String>,
    pub app: String,
}

#[derive(uniffi::Record)]
pub struct ServerInfo {
    pub has_vault: bool,
    pub version: String,
    /// The address in use.
    pub address: Option<String>,
    /// False once the container cannot grow any more; nil before the link key is proven.
    pub room: Option<bool>,
}

#[derive(uniffi::Record)]
pub struct ServerInvitation {
    /// Text of the QR code for the other device.
    pub code: String,
    pub expires_ms: u64,
}

fn key32(b: &[u8]) -> Outcome<[u8; 32]> {
    b.try_into().map_err(|_| ServerFailure::Failed)
}

/// The user's own server: pairing, the link key, and the store for the sync engine.
#[derive(uniffi::Object)]
pub struct ServerLink {
    client: Arc<cli::Client>,
    secret: DeviceSecret,
    key: Mutex<Option<LinkKey>>,
    store: Mutex<Option<Arc<PackStore>>>,
    device: ServerDevice,
    parts: String,
}

impl ServerLink {
    fn build(
        server: pairing::Server,
        secret: DeviceSecret,
        transport: Arc<dyn ServerTransport>,
        device: ServerDevice,
        parts: String,
    ) -> Self {
        let copy = DeviceSecret::restore(*secret.expose_for_keychain());
        let transport: Arc<dyn cli::Transport> = Arc::new(Adapter(transport));
        Self {
            client: Arc::new(cli::Client::new(transport, server, copy)),
            secret,
            key: Mutex::new(None),
            store: Mutex::new(None),
            device,
            parts,
        }
    }

    fn set_key(&self, key: LinkKey) {
        let copy = LinkKey::restore(*key.expose_for_keychain());
        self.client.set_link_key(Some(copy));
        *lock(&self.key) = Some(key);
        *lock(&self.store) = None;
    }

    fn store(&self) -> Outcome<Arc<PackStore>> {
        let mut store = lock(&self.store);
        if let Some(s) = &*store {
            return Ok(s.clone());
        }
        let key = lock(&self.key);
        let key = key.as_ref().ok_or(ServerFailure::Failed)?;
        let info = DeviceInfo {
            public_key: self.secret.public(),
            model: self.device.model.clone(),
            name: self.device.name.clone(),
            app: self.device.app.clone(),
        };
        // beside the pieces, which are deleted at every start
        let uploads = std::path::Path::new(&self.parts).with_file_name("link-resume");
        let new = PackStore::new(
            self.client.clone(),
            LinkKey::restore(*key.expose_for_keychain()),
            self.client.server().pk,
            info,
            &self.parts,
        );
        let new = Arc::new(new.resuming(uploads));
        *store = Some(new.clone());
        Ok(new)
    }
}

#[uniffi::export]
impl ServerLink {
    /// Introduces this device to the server with a pairing code. `parts` is a directory for this
    /// object alone; its content is deleted.
    #[uniffi::constructor]
    pub fn pair(
        code: String,
        transport: Arc<dyn ServerTransport>,
        device: ServerDevice,
        parts: String,
    ) -> Outcome<Arc<Self>> {
        let code = pairing::parse(&code).ok_or(ServerFailure::NotACode)?;
        let secret = DeviceSecret::generate()?;
        let link = Self::build(code.server, secret, transport, device, parts);
        link.client.pair(&cli::Admission::Token(code.token))?;
        Ok(Arc::new(link))
    }

    /// Without a camera: address and code as the admin page shows them. Only the server that made
    /// the code can answer to it.
    #[uniffi::constructor]
    pub fn pair_typed(
        address: String,
        code: String,
        transport: Arc<dyn ServerTransport>,
        device: ServerDevice,
        parts: String,
    ) -> Outcome<Arc<Self>> {
        let address = pairing::typed_address(&address).ok_or(ServerFailure::NotAnAddress)?;
        let code = pairing::typed_code(&code).ok_or(ServerFailure::NotACode)?;
        let server = pairing::Server {
            // the server says it in its first answer
            pk: [0; 32],
            addresses: vec![address],
            pins: Vec::new(),
        };
        let link = Self::build(server, DeviceSecret::generate()?, transport, device, parts);
        link.client.pair(&cli::Admission::Code(code))?;
        Ok(Arc::new(link))
    }

    /// Certificates the server has named inside the tunnel.
    pub fn pins(&self) -> Vec<Vec<u8>> {
        let server = self.client.server();
        server.pins.iter().map(|p| p.to_vec()).collect()
    }

    /// From the keychain.
    #[uniffi::constructor]
    pub fn restore(
        account: ServerAccount,
        transport: Arc<dyn ServerTransport>,
        device: ServerDevice,
        parts: String,
    ) -> Outcome<Arc<Self>> {
        let server = pairing::Server {
            pk: key32(&account.server_key)?,
            addresses: account.addresses,
            pins: account.pins.iter().filter_map(|p| key32(p).ok()).collect(),
        };
        let secret = DeviceSecret::restore(key32(&account.device_secret)?);
        let link = Self::build(server, secret, transport, device, parts);
        link.set_key(LinkKey::restore(key32(&account.link_key)?));
        Ok(Arc::new(link))
    }

    /// For the keychain; nil before there is a link key.
    pub fn account(&self) -> Option<ServerAccount> {
        let server = self.client.server();
        let key = lock(&self.key);
        Some(ServerAccount {
            server_key: server.pk.to_vec(),
            addresses: server.addresses,
            pins: server.pins.iter().map(|p| p.to_vec()).collect(),
            device_secret: self.secret.expose_for_keychain().to_vec(),
            link_key: key.as_ref()?.expose_for_keychain().to_vec(),
        })
    }

    /// Asks the server, and takes over new addresses and certificates it names.
    pub fn info(&self) -> Outcome<ServerInfo> {
        let info = self.client.info()?;
        self.client.follow(&info);
        let address = self.client.connected_to();
        // not shown as connected any longer than necessary
        self.client.close();
        Ok(ServerInfo {
            has_vault: info.init,
            version: info.version,
            address,
            room: info.open.map(|o| o.room),
        })
    }

    /// Opens the vault on the server with its master password, checked on this device. Nothing
    /// but the encrypted vault header is transferred before it is right.
    pub fn open_vault(&self, password: String) -> Outcome<()> {
        let password = Zeroizing::new(password);
        let entry = self.client.entry()?.ok_or(ServerFailure::NoVault)?;
        let key = open_with_password(&entry, &password, &self.client.server().pk)?;
        self.set_key(key);
        // now the server has to agree as well
        match self.client.info()?.open {
            Some(_) => Ok(()),
            None => Err(ServerFailure::Failed),
        }
    }

    /// Gets the server ready for the open main vault: an empty one is taken over with a new link
    /// key; then the key is sealed for this vault. Turning Link on comes next.
    pub fn prepare(&self, vault: Arc<VaultHandle>) -> Outcome<()> {
        if lock(&self.key).is_none() {
            let key = LinkKey::generate()?;
            let copy = LinkKey::restore(*key.expose_for_keychain());
            match self.client.claim(copy) {
                Ok(()) => {}
                Err(srv::ServerError::NotAllowed) => return Err(ServerFailure::VaultThere),
                Err(e) => return Err(e.into()),
            }
            self.set_key(key);
        }
        let entry = {
            let key = lock(&self.key);
            let key = key.as_ref().ok_or(ServerFailure::Failed)?;
            vault.vault.link_entry(key, &self.client.server().pk)?
        };
        self.store()?.set_entry(&entry);
        Ok(())
    }

    /// After another device has changed the link key: finds the new one with the open main
    /// vault. False if the server holds another vault.
    pub fn renew_key(&self, vault: Arc<VaultHandle>) -> Outcome<bool> {
        self.client.set_link_key(None);
        let entry = self.client.entry()?.ok_or(ServerFailure::NoVault)?;
        match vault
            .vault
            .link_key_from(&entry, &self.client.server().pk)?
        {
            Some(key) => {
                self.set_key(key);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The store for `LinkEngine`. Valid until the link key changes.
    pub fn remote(&self) -> Outcome<Arc<dyn RemoteStore>> {
        Ok(Arc::new(ServerStore(self.store()?)))
    }

    /// A code that lets one more device in, once and for ten minutes.
    pub fn invite(&self) -> Outcome<ServerInvitation> {
        let info = self.client.info()?;
        let server = self.client.follow(&info);
        let (token, expires_ms) = self.client.invite()?;
        let code = pairing::encode(&pairing::PairingCode { server, token })?;
        Ok(ServerInvitation { code, expires_ms })
    }

    /// This device as the admin page lists it, `XXXX·XXXX`.
    pub fn device_fingerprint(&self) -> String {
        pairing::device_short(&self.secret.public())
    }

    /// The server as its admin page shows it, `XXXX-XXXX-XXXX-XXXX`.
    pub fn server_fingerprint(&self) -> String {
        pairing::comparison(&self.client.server().pk)
    }

    /// Takes this device off the server's list, when Link is turned off here.
    pub fn leave(&self) -> Outcome<()> {
        Ok(self.client.leave()?)
    }

    /// Destroys the vault on the server and has it tell the other devices. True once there is
    /// nothing left to do, also if this device or its link key counts no longer.
    pub fn purge(&self, order: Vec<u8>) -> bool {
        matches!(
            self.client.purge(&order),
            Ok(()) | Err(srv::ServerError::Refused | srv::ServerError::Locked)
        )
    }

    /// Off while traffic costs money: half empty packs then stay as they are.
    pub fn set_tidies(&self, on: bool) -> Outcome<()> {
        self.store()?.set_compacts(on);
        Ok(())
    }

    /// Devices that are let in to this vault.
    pub fn device_count(&self) -> Outcome<u32> {
        let count = self.client.devices()?.len() as u32;
        self.client.close();
        Ok(count)
    }

    pub fn cancel_invite(&self) -> Outcome<()> {
        Ok(self.client.cancel_invite()?)
    }
}

/// PackStore for Swift, which hands it on to the engine like any other store.
struct ServerStore(Arc<PackStore>);

type Stored<T> = core::result::Result<T, RemoteStoreError>;

impl RemoteStore for ServerStore {
    fn account(&self) -> Stored<Vec<u8>> {
        Ok(self.0.account()?)
    }
    fn header(&self) -> Stored<Option<RemoteHeaderFile>> {
        Ok(self.0.header()?.map(|h| RemoteHeaderFile {
            bytes: h.bytes,
            version: h.version,
            conflicts: h.conflicts,
        }))
    }
    fn put_header(&self, bytes: Vec<u8>, expected: Option<String>) -> Stored<PutHeaderResult> {
        Ok(match self.0.put_header(&bytes, expected.as_deref())? {
            PutHeader::Done { version } => PutHeaderResult::Done { version },
            PutHeader::Stale => PutHeaderResult::Stale,
        })
    }
    fn delete_header(&self) -> Stored<()> {
        Ok(self.0.delete_header()?)
    }
    fn list(&self) -> Stored<Vec<RemoteObjectInfo>> {
        let list = self.0.list()?.into_iter();
        Ok(list
            .map(|o| RemoteObjectInfo {
                id: o.id,
                size: o.size,
                modified_ms: o.modified_ms,
            })
            .collect())
    }
    fn prefetch(&self, ids: Vec<String>) -> Stored<()> {
        Ok(self.0.prefetch(&ids)?)
    }
    fn download(&self, id: String, dest: String) -> Stored<()> {
        Ok(self.0.download(&id, Path::new(&dest))?)
    }
    fn upload(&self, id: String, src: String) -> Stored<()> {
        Ok(self.0.upload(&id, Path::new(&src))?)
    }
    fn delete(&self, id: String) -> Stored<()> {
        Ok(self.0.delete(&id)?)
    }
    fn marker(&self) -> Stored<Option<Vec<u8>>> {
        Ok(self.0.marker()?)
    }
    fn put_marker(&self, bytes: Vec<u8>) -> Stored<()> {
        Ok(self.0.put_marker(&bytes)?)
    }
    fn clear(&self) -> Stored<()> {
        Ok(self.0.clear()?)
    }
    fn flush(&self) -> Stored<()> {
        Ok(self.0.flush()?)
    }
    fn finish(&self) -> Stored<()> {
        Ok(self.0.finish()?)
    }
    fn reset(&self) -> Stored<()> {
        Ok(self.0.reset()?)
    }
}
