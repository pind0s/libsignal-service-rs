#!/bin/bash
set -euo pipefail

update_proto() {
	case "$1" in
	  Signal-Android)
	  	git_revision="v8.40.2"
        ;;
	  Signal-Desktop)
	  	git_revision="v8.39.3"
        ;;
	esac
	curl -LsOf https://raw.githubusercontent.com/signalapp/${1}/${git_revision}/${2}
}

update_proto Signal-Android lib/libsignal-service/src/main/protowire/Groups.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/Provisioning.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/SignalService.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/StickerResources.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/StorageService.proto
update_proto Signal-Android core/network/src/main/protowire/WebSocketResources.proto

update_proto Signal-Desktop protos/Backups.proto
update_proto Signal-Desktop protos/DeviceName.proto
