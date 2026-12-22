package gomatrixserverlib

import (
	"encoding/json"
	"testing"

	"github.com/gamesguru/gomatrixserverlib/spec"
)

// A kick whose target changed their membership (e.g. a profile update) after
// joining reaches the old join only through an event which is in the auth
// difference but in neither state set. The control set has to follow that link,
// or the old join is ordered after the kick and silently undoes it.
func TestStateResolutionKickSurvivesOlderJoin(t *testing.T) {
	alice, bob := "@alice:example.com", "@bob:example.com"

	for _, version := range []RoomVersion{RoomVersionV11, RoomVersionV12} {
		t.Run(string(version), func(t *testing.T) {
			impl := MustGetRoomVersion(version)
			var all []PDU
			var roomID string
			var create PDU

			event := func(evType, sender, stateKey string, ts int, content map[string]any, auth ...PDU) PDU {
				authIDs := []string{}
				if create != nil && version != RoomVersionV12 {
					authIDs = append(authIDs, create.EventID())
				}
				for _, a := range auth {
					authIDs = append(authIDs, a.EventID())
				}
				fields := map[string]any{
					"type": evType, "sender": sender, "state_key": stateKey, "content": content,
					"origin_server_ts": ts, "depth": ts, "auth_events": authIDs, "prev_events": []string{},
					"hashes": map[string]string{"sha256": ""},
				}
				if roomID != "" {
					fields["room_id"] = roomID
				}
				raw, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				pdu, err := impl.NewEventFromTrustedJSON(raw, false)
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, pdu)
				return pdu
			}

			if version != RoomVersionV12 {
				roomID = "!room:example.com"
			}
			create = event(spec.MRoomCreate, alice, "", 1,
				map[string]any{"creator": alice, "room_version": string(version)})
			if version == RoomVersionV12 {
				roomID = "!" + create.EventID()[1:]
			}

			// Room creators must not be listed in the power levels from v12.
			users := map[string]int{alice: 100}
			if version == RoomVersionV12 {
				users = map[string]int{}
			}

			join := map[string]any{"membership": "join"}
			aliceJoin := event(spec.MRoomMember, alice, alice, 2, join)
			power := event(spec.MRoomPowerLevels, alice, "", 3, map[string]any{"users": users}, aliceJoin)
			rules := event(spec.MRoomJoinRules, alice, "", 4, map[string]any{"join_rule": "public"}, power, aliceJoin)
			oldJoin := event(spec.MRoomMember, bob, bob, 5, join, power, rules)
			profile := event(spec.MRoomMember, bob, bob, 6,
				map[string]any{"membership": "join", "displayname": "Bob"}, power, rules, oldJoin)
			kick := event(spec.MRoomMember, alice, bob, 7,
				map[string]any{"membership": "leave"}, power, aliceJoin, profile)

			shared := []PDU{create, aliceJoin, power, rules}
			current := append(append([]PDU{}, shared...), kick)
			old := append(append([]PDU{}, shared...), oldJoin)

			userID := func(_ spec.RoomID, sender spec.SenderID) (*spec.UserID, error) {
				return spec.NewUserID(string(sender), true)
			}
			notRejected := func(string) bool { return false }

			check := func(name string, resolved []PDU) {
				for _, pdu := range resolved {
					if pdu.Type() == spec.MRoomMember && pdu.StateKeyEquals(bob) && pdu.EventID() != kick.EventID() {
						t.Errorf("%s: kick was undone, bob resolved to %s", name, pdu.Content())
					}
				}
			}

			resolved, err := ResolveConflictsNew(version, [][]PDU{current, old}, all, userID, notRejected)
			if err != nil {
				t.Fatal(err)
			}
			check("ResolveConflictsNew", resolved)

		})
	}
}
