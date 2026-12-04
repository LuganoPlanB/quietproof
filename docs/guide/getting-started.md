# Run a signature-custody example on regtest

Start a disposable Bitcoin Core 32.1 node and fund a new wallet. Run these commands in the same Bash session, using your installed Core binaries.

```sh
BITCOIN_BIN=/absolute/path/to/bitcoin-32.1/bin
QP="$(pwd)/build/quietproof"
DEMO=$(mktemp -d "${TMPDIR:-/tmp}/quietproof-demo.XXXXXX")
chmod 700 "$DEMO"
RPC_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
RPC_URL="http://127.0.0.1:$RPC_PORT/"
NODE_PID=
core() { "$BITCOIN_BIN/bitcoin-cli" -regtest -datadir="$DEMO" -rpcport="$RPC_PORT" "$@"; }
stop_demo() {
  if [ -n "$NODE_PID" ]; then
    core stop >/dev/null 2>&1 || kill "$NODE_PID" 2>/dev/null || true
    wait "$NODE_PID" || true
    NODE_PID=
  fi
}
trap stop_demo EXIT
start_demo() {
  "$BITCOIN_BIN/bitcoind" -regtest -server=1 -datadir="$DEMO" \
    -rpcport="$RPC_PORT" -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 \
    -listen=0 -connect=0 -dnsseed=0 -discover=0 -natpmp=0 \
    -fallbackfee=0.0002 >"$DEMO/node.log" 2>&1 &
  NODE_PID=$!
  for attempt in {1..100}; do
    if core getblockchaininfo >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  printf '%s\n' 'Regtest startup failed; inspect the private node.log' >&2
  return 1
}
start_demo
core createwallet funding >/dev/null
MINER=$(core -rpcwallet=funding getnewaddress '' bech32)
core generatetoaddress 101 "$MINER" >/dev/null
```

Continue with [signing and proving on regtest](./signature-possession#try-stock-core32-1-on-isolated-regtest). The shell trap stops the node when you exit.
