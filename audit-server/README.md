# Go2QuickSupport Audit Server

Collector indipendente per RustDesk Server OSS. Registra richieste, autorizzazioni,
chiusure, ID e IP del tecnico e metadati dei trasferimenti. I nomi e i contenuti
dei file non vengono inviati dal client Go2QuickSupport.

## Deploy sulla VM RustDesk

1. Da Windows eseguire `./generate_deploy_env.ps1`. Lo script crea
   `.env.deploy`, configura il token di ingestione nei GitHub Secrets e imposta
   l'URL del collector nelle GitHub Actions Variables.
2. Copiare questa cartella sulla VM, ad esempio in `/opt/go2quicksupport-audit`.
3. Copiare `.env.deploy` come `.env` sulla VM. Il file contiene segreti e non
   deve essere pubblicato o aggiunto a Git.
4. Inoltrare dal firewall `80/TCP` e `443/TCP` verso la VM.
5. Verificare che il record DNS `go2quicksupport.go2tec.it` punti all'IP pubblico.
6. Avviare:

```bash
cd /opt/go2quicksupport-audit
docker compose up -d --build
docker compose logs -f
```

Caddy ottiene e rinnova automaticamente il certificato TLS. Il collector non
pubblica la porta 8080: è raggiungibile soltanto dalla rete Docker.
Questo Compose è indipendente da `oss.yml`: i due stack possono essere avviati
da directory diverse sulla stessa VM.

## Consultazione

Aprire `https://go2quicksupport.go2tec.it/` e autenticarsi con utente `admin` e
la password `AUDIT_ADMIN_PASSWORD`. È disponibile anche l'esportazione CSV.

## Backup

Il database SQLite è nel volume Docker `audit-data`. Eseguire il backup del
volume secondo la procedura di backup della VM. La conservazione predefinita è
180 giorni; usare `0` per conservarli indefinitamente.
