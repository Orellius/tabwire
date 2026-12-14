#!/usr/bin/env bash
# Build & install Tabwire (Apache-2.0):
#   1. Builds clean-room Chromium + Gecko WebExtensions via `bun run build`
#   2. Builds stripped Rust release binary (`tabwire`)
#   3. Installs binary outside ~/Documents (~/.tabwire/bin/) to avoid macOS TCC blocks
#   4. Registers Native Messaging Host for ALL Chromium-family & Gecko-family browsers
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="$HOME/.tabwire/bin"
LOCAL_BIN="$HOME/.local/bin"
CHROMIUM_EXT_ID="eeghcdkhmopnaampakolhjgoabhmmfoj"
CWS_EXT_ID="${TABWIRE_CWS_EXT_ID:-}"
GECKO_EXT_ID="tabwire@orellius.ai"

echo "==> Building clean-room Chromium & Gecko extensions (bun)..."
(cd "$REPO_DIR" && bun run build)

echo "==> Building tabwire (--release)..."
(cd "$REPO_DIR" && cargo build --release)

echo "==> Installing runtime to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR" "$LOCAL_BIN"
cp "$REPO_DIR/target/release/tabwire" "$INSTALL_DIR/tabwire.new"
chmod +x "$INSTALL_DIR/tabwire.new"
mv -f "$INSTALL_DIR/tabwire.new" "$INSTALL_DIR/tabwire"
ln -sf "$INSTALL_DIR/tabwire" "$LOCAL_BIN/tabwire"

cp "$REPO_DIR/tools/tabwire-native-host.sh" "$INSTALL_DIR/native-host.sh"
chmod +x "$INSTALL_DIR/native-host.sh"

ALLOWED_ORIGINS="\"chrome-extension://$CHROMIUM_EXT_ID/\""
if [[ -n "$CWS_EXT_ID" && "$CWS_EXT_ID" != "$CHROMIUM_EXT_ID" ]]; then
  ALLOWED_ORIGINS="$ALLOWED_ORIGINS,
    \"chrome-extension://$CWS_EXT_ID/\""
fi

CHROMIUM_MANIFEST=$(cat <<EOF
{
  "name": "com.tabwire.bridge",
  "description": "Tabwire Rust Native Messaging Host (Chromium)",
  "path": "$INSTALL_DIR/native-host.sh",
  "type": "stdio",
  "allowed_origins": [
    $ALLOWED_ORIGINS
  ]
}
EOF
)

GECKO_MANIFEST=$(cat <<EOF
{
  "name": "com.tabwire.bridge",
  "description": "Tabwire Rust Native Messaging Host (Firefox / Zen / Gecko)",
  "path": "$INSTALL_DIR/native-host.sh",
  "type": "stdio",
  "allowed_extensions": [
    "$GECKO_EXT_ID"
  ]
}
EOF
)

register_if_detected() {
  local dir="$1"
  local content="$2"
  local app_path="${3:-}"
  local force="${4:-0}"
  local parent
  parent="$(dirname "$dir")"
  if [[ "$force" == "1" || -d "$parent" || ( -n "$app_path" && -d "$app_path" ) ]]; then
    mkdir -p "$dir"
    printf '%s\n' "$content" > "$dir/com.tabwire.bridge.json"
    echo "    Registered: $dir/com.tabwire.bridge.json"
  fi
}

echo "==> Registering Native Messaging manifests..."
if [[ "$(uname -s)" == "Darwin" ]]; then
  APP_SUP="$HOME/Library/Application Support"
  # Chromium family (registers every installed or configured browser on macOS)
  register_if_detected "$APP_SUP/BraveSoftware/Brave-Browser/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Brave Browser.app" 1
  register_if_detected "$APP_SUP/Google/Chrome/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Google Chrome.app" 1
  register_if_detected "$APP_SUP/Google/Chrome Canary/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Google Chrome Canary.app" 0
  register_if_detected "$APP_SUP/Chromium/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Chromium.app" 0
  register_if_detected "$APP_SUP/Arc/User Data/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Arc.app" 0
  register_if_detected "$APP_SUP/Dia/User Data/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Dia.app" 0
  register_if_detected "$APP_SUP/Comet/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Comet.app" 0
  register_if_detected "$APP_SUP/Microsoft Edge/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Microsoft Edge.app" 0
  register_if_detected "$APP_SUP/Vivaldi/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Vivaldi.app" 0
  register_if_detected "$APP_SUP/com.operasoftware.Opera/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Opera.app" 0
  register_if_detected "$APP_SUP/net.imput.helium/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "/Applications/Helium.app" 0

  # Gecko family (macOS Mozilla path is shared by Firefox, Zen Browser, Floorp, and Waterfox!)
  register_if_detected "$APP_SUP/Mozilla/NativeMessagingHosts" "$GECKO_MANIFEST" "/Applications/Firefox.app" 1
  register_if_detected "$APP_SUP/LibreWolf/NativeMessagingHosts" "$GECKO_MANIFEST" "/Applications/LibreWolf.app" 0
else
  # Linux Chromium family
  register_if_detected "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "" 1
  register_if_detected "$HOME/.config/google-chrome/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "" 1
  register_if_detected "$HOME/.config/chromium/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "" 0
  register_if_detected "$HOME/.config/microsoft-edge/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "" 0
  register_if_detected "$HOME/.config/vivaldi/NativeMessagingHosts" "$CHROMIUM_MANIFEST" "" 0
  # Linux Gecko family (Firefox, Zen Browser, Floorp, LibreWolf)
  register_if_detected "$HOME/.mozilla/native-messaging-hosts" "$GECKO_MANIFEST" "" 1
  register_if_detected "$HOME/.librewolf/native-messaging-hosts" "$GECKO_MANIFEST" "" 0
fi

echo ""
echo "Tabwire installed!"
echo "  Binary / CLI:       $INSTALL_DIR/tabwire (symlinked at $LOCAL_BIN/tabwire)"
echo "  Chromium Extension: $REPO_DIR/dist/chromium (ID: $CHROMIUM_EXT_ID)"
echo "  Gecko Extension:    $REPO_DIR/dist/gecko    (ID: $GECKO_EXT_ID)"
echo ""
echo "Load extensions:"
echo "  - Brave / Chrome / Arc / Edge / Vivaldi / Dia / Comet:"
echo "      Extensions -> Developer mode -> Load unpacked -> $REPO_DIR/dist/chromium"
echo "  - Firefox / Zen Browser / Floorp / LibreWolf:"
echo "      about:debugging#/runtime/this-firefox -> Load Temporary Add-on -> $REPO_DIR/dist/gecko/manifest.json"
