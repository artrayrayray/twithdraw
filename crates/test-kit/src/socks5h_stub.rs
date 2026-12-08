use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksConnectionRecord {
    pub username: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub atyp_was_domain: bool,
}

pub struct Socks5hStubServer {
    addr: SocketAddr,
    records: Arc<Mutex<Vec<SocksConnectionRecord>>>,
    task: JoinHandle<()>,
}

impl Drop for Socks5hStubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Socks5hStubServer {
    pub async fn start(host_map: HashMap<String, SocketAddr>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind socks5h stub");
        let addr = listener.local_addr().expect("local addr");
        let records = Arc::new(Mutex::new(Vec::new()));
        let records_clone = Arc::clone(&records);
        let map = Arc::new(host_map);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let rec = Arc::clone(&records_clone);
                let map_ref = Arc::clone(&map);
                tokio::spawn(async move {
                    let _ = handle_socks5_client(stream, map_ref, rec).await;
                });
            }
        });

        Self {
            addr,
            records,
            task,
        }
    }

    pub fn proxy_url(&self) -> String {
        format!("socks5h://127.0.0.1:{}", self.addr.port())
    }

    pub fn records(&self) -> Vec<SocksConnectionRecord> {
        self.records.lock().expect("records mutex").clone()
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    host_map: Arc<HashMap<String, SocketAddr>>,
    records: Arc<Mutex<Vec<SocksConnectionRecord>>>,
) -> std::io::Result<()> {
    let ver = client.read_u8().await?;
    if ver != 0x05 {
        return Ok(());
    }
    let nmethods = client.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    let mut username = None;
    if methods.contains(&0x02) {
        client.write_all(&[0x05, 0x02]).await?;
        let auth_ver = client.read_u8().await?;
        if auth_ver != 0x01 {
            return Ok(());
        }
        let ulen = client.read_u8().await? as usize;
        let mut ubytes = vec![0u8; ulen];
        client.read_exact(&mut ubytes).await?;
        let plen = client.read_u8().await? as usize;
        let mut pbytes = vec![0u8; plen];
        client.read_exact(&mut pbytes).await?;
        username = Some(String::from_utf8_lossy(&ubytes).to_string());
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        client.write_all(&[0x05, 0x00]).await?;
    }

    let mut req_head = [0u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let (target_host, atyp_was_domain) = match req_head[3] {
        0x03 => {
            let dlen = client.read_u8().await? as usize;
            let mut dbytes = vec![0u8; dlen];
            client.read_exact(&mut dbytes).await?;
            (String::from_utf8_lossy(&dbytes).to_string(), true)
        }
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            (format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]), false)
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };
    let target_port = client.read_u16().await?;

    records
        .lock()
        .expect("records mutex")
        .push(SocksConnectionRecord {
            username,
            target_host: target_host.clone(),
            target_port,
            atyp_was_domain,
        });

    let dest_addr = if let Some(mapped) = host_map.get(&target_host) {
        *mapped
    } else if target_host == "127.0.0.1" {
        SocketAddr::from(([127, 0, 0, 1], target_port))
    } else {
        client
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    };

    let Ok(mut upstream) = TcpStream::connect(dest_addr).await else {
        client
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
