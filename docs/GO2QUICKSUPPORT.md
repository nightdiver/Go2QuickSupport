# Go2QuickSupport

Go2QuickSupport è il client Windows x64 portable per assistenza presidiata di Go2Tec. Il fork deriva da RustDesk 1.5.4 ed è distribuito secondo AGPL-3.0; il codice sorgente corrispondente deve accompagnare ogni distribuzione binaria.

## Configurazione di build

Le impostazioni sensibili non sono modificabili dalla UI e vengono fissate nel backend Rust:

| Variabile | Contenuto |
| --- | --- |
| `GO2QS_HBBS_HOST` | FQDN del server ID/rendezvous HBBS, con porta se non standard |
| `GO2QS_HBBR_HOST` | FQDN del relay HBBR, con porta se non standard |
| `GO2QS_SERVER_PUBLIC_KEY` | chiave pubblica del server self-hosted |
| `GO2QS_VERSION` | versione visualizzata e incorporata nella build |

Il logo è parametrico tramite `--go2-logo <file.png>`; se omesso viene usato `flutter/assets/go2tec.png` incluso nel repository.

La build fallisce se i primi tre valori mancano. Il profilo impone modalità incoming-only, password temporanea di 8 caratteri, clipboard e file transfer attivi, tunnel disattivo, lingua italiana, impossibilità di installazione/configurazione e blocco delle password permanenti. Il backend rifiuta anche “switch sides” e non riutilizza sessioni attendibili/recenti. Dopo la verifica della password, mantiene la sessione non autorizzata fino al consenso esplicito nella finestra di accettazione.

## Build locale Windows x64

Prerequisiti: Visual Studio 2022 con Desktop development with C++, LLVM 15, Rust 1.75, Flutter 3.24.5, Python 3, vcpkg al commit indicato nella workflow. Inizializzare i submodule e generare il bridge come nella workflow, quindi in PowerShell:

```powershell
$env:GO2QS_HBBS_HOST = 'hbbs.example.it:21116'
$env:GO2QS_HBBR_HOST = 'hbbr.example.it:21117'
$env:GO2QS_SERVER_PUBLIC_KEY = '<chiave-pubblica>'
$env:GO2QS_VERSION = '1.5.4-go2.1'
python build.py --portable --flutter --hwcodec --go2-quicksupport --go2-logo .\branding\go2tec.png
```

L’output del packer è in `libs/portable`. Rinominare il singolo eseguibile in `Go2QuickSupport.exe`.

## GitHub Actions e firma

Configurare le repository variables `GO2QS_HBBS_HOST`, `GO2QS_HBBR_HOST` e i secrets `GO2QS_SERVER_PUBLIC_KEY`, `CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD`. La workflow produce l’EXE firmato e il checksum SHA256. Un tag `go2quicksupport-v*` crea una release GitHub in bozza, da pubblicare dopo i test di accettazione.

## Aggiornamenti upstream

```powershell
git fetch upstream --tags
git checkout codex/go2quicksupport
git merge --no-ff <nuovo-tag-stabile>
git submodule update --init --recursive
```

Risolvere i conflitti mantenendo il feature flag `go2-quicksupport`; poi ripetere test Rust, analisi Flutter, build e checklist. Non modificare la cronologia del tag upstream. Conservare `upstream` su `https://github.com/rustdesk/rustdesk.git`.

## Test funzionale e di sicurezza

Eseguire su una VM Windows pulita e una postazione tecnica con il client RustDesk standard sullo stesso server:

1. Avviare l’EXE senza privilegi e verificare logo, italiano, ID, nuova password a ogni riavvio, copia dei valori, stato e versione.
2. Verificare che non compaiano installazione, impostazioni, rubrica o avvio di connessioni in uscita e che non venga creato alcun servizio persistente.
3. Collegarsi con password corretta: la sessione deve restare bloccata finché l’utente non accetta. Rifiuto e timeout non devono autorizzare.
4. Verificare clipboard bidirezionale e trasferimento file; verificare che TCP tunneling, password permanente, trusted-device/unattended access e modifica server siano rifiutati.
5. Richiedere elevazione UAC dalla sessione e verificare messaggio/consenso locale.
6. Chiudere Go2QuickSupport durante una sessione: il tecnico deve perdere immediatamente controllo, clipboard e file transfer.
7. Con firewall/DNS logging, verificare che il processo contatti esclusivamente HBBS/HBBR configurati e non domini/server pubblici RustDesk.
8. Eseguire `signtool verify /pa /v Go2QuickSupport.exe` e confrontare `Get-FileHash` con il file `.sha256`.

La prova di rete e UAC richiede un ambiente Windows con server self-hosted raggiungibile e non può essere sostituita dai test unitari.
