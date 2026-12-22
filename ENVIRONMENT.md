# Test environment (Table 10a)

All services ran on one laptop, without per-container resource limits.

| Item | Value |
|---|---|
| Machine | ASUS Vivobook K3605ZC laptop, single host |
| Processor | Intel Core i7-12700H, 14 cores, 20 logical processors |
| Memory | 23.7 GiB on the host; 11.5 GiB available to the Docker virtual machine |
| Operating system | Windows 11 Home Single Language 10.0.26300; WSL 2.7.3.0, kernel 6.6.114.1 |
| Container runtime | Docker Desktop 4.103.0, Engine 29.10.2, containerd 2.4.2, runc 1.5.3; 20 virtual processors |
| Ledger | Hyperledger Fabric 2.5.9: 1 Raft orderer, 3 peers, 2 chaincodes as external services |
| Data services | PostgreSQL 15.20, Redis 7.4.12, Kafka (Confluent 7.5.0, with ZooKeeper 7.5.0), Keycloak 22.0 |
| Runner | Python 3.11.18; packages pinned in `experiments/requirements.txt` |

The ledger connector ran as a Node.js process on the Windows host. All other services ran in Docker.
The dashboard and the log-analytics stack were not started. Latencies contain no wide-area network delay.
