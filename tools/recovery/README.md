# Offline recovery

Build this optional Linux helper independently using Go 1.24 or later.
The example targets a Linux AMD64 Exit. For Local, set the role to local and use the router architecture.

    CGO_ENABLED=0 GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.role=exit" -o bft-recovery .

Run as root outside configuration directories. Pause edits and subscription refreshes during capture.
Use separate private storage for your key and retain a copy offline. A lost key cannot be reset.

    ./bft-recovery keygen /secure/recovery.key
    ./bft-recovery backup /secure/recovery.key snapshot.bft
    ./bft-recovery verify /secure/recovery.key snapshot.bft
    ./bft-recovery restore /secure/recovery.key snapshot.bft ./review

Each output must be new. Restore authenticates the archive and writes private files to a new review directory only.
Review addresses, mapping, permissions, service startup and dependencies before activation.
The Local snapshot contains device data, named BFT network sections, binding rules and managed service scripts.
Merge only the BFT UCI sections, never replace the entire network configuration.
The Exit snapshot contains the state directory and optional service defaults. Recovered service scripts need executable permissions.
Back up the destination separately before replacing any live configuration. No OS packages or provider firewall policies are included.
