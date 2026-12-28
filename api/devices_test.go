package api

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

// Devices: a login binds the session to a device ID; the device list, the signed revoke
// action, and what a revoked device can still do (nothing).

// as returns another device of the same vault (same login key, the given device ID, no
// tokens), like a phone that joined the vault.
func (e *env) as(d *device, deviceID string) *device {
	c := *d
	c.id, c.access, c.refresh = deviceID, "", ""
	e.remember(deviceID)
	return &c
}

func (e *env) loginAs(d *device) resp {
	return e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), testOrigin))
}

func revokePath(vaultID, deviceID string) string {
	return strings.Replace(vaultPath(protocol.PathDeviceRevoke, vaultID), "{device}", deviceID, 1)
}

func (e *env) revokeReq(d *device, deviceID string) protocol.RevokeDeviceRequest {
	req := protocol.RevokeDeviceRequest{DeviceID: deviceID, Nonce: e.nonce(d.vaultID)}
	req.Signature = e.sign(d, req.Nonce, protocol.ActionRevokeDevice, req.SignedBody())
	return req
}

func (e *env) devices(d *device) []protocol.Device {
	e.t.Helper()
	r := e.do("GET", vaultPath(protocol.PathDevices, d.vaultID), d.access, nil)
	e.want(r, 200, "")
	return decode[protocol.DevicesResponse](e, r).Devices
}

func TestDevicesLoginListAndRevoke(t *testing.T) {
	e := newEnv(t)
	mac := e.newDevice()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(mac, e.newInvite())), 201, "")
	devMac, devPhone := mac.id, newID()
	e.setTokens(mac, e.loginAs(mac))
	phone := e.as(mac, devPhone)
	e.setTokens(phone, e.loginAs(phone))

	got := e.devices(mac)
	if len(got) != 2 || got[0].DeviceID != devMac || got[1].DeviceID != devPhone || got[0].Revoked ||
		got[0].CreatedDay != "2026-12-17" || got[0].LastSeenDay != "2026-12-17" {
		t.Fatalf("devices = %+v", got)
	}

	// The body must name the same device.
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, e.revokeReq(mac, newID())), 400, protocol.CodeBadRequest)
	// A wrong signature (another key) is refused; nothing changes.
	bad := e.revokeReq(mac, devPhone)
	_, other, _ := ed25519.GenerateKey(nil)
	msg, _ := protocol.ActionMessage(testOrigin, mac.vaultID, bad.Nonce, protocol.ActionRevokeDevice, bad.SignedBody())
	bad.Signature = protocol.EncodeBase64(ed25519.Sign(other, msg))
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, bad), 403, protocol.CodeForbidden)
	// A delete-vault signature never works as a revoke.
	wrong := protocol.RevokeDeviceRequest{DeviceID: devPhone, Nonce: e.nonce(mac.vaultID)}
	wrong.Signature = e.sign(mac, wrong.Nonce, protocol.ActionDeleteVault, wrong.SignedBody())
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, wrong), 403, protocol.CodeForbidden)
	// Unknown device.
	unknown := newID()
	e.remember(unknown)
	e.want(e.do("POST", revokePath(mac.vaultID, unknown), mac.access, e.revokeReq(mac, unknown)), 404, protocol.CodeNotFound)
	e.pull(phone, 0) // still syncing

	// Sign the phone out.
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, e.revokeReq(mac, devPhone)), 204, "")
	if got := e.devices(mac); len(got) != 2 || !got[1].Revoked || got[0].Revoked {
		t.Fatalf("devices after revoke = %+v", got)
	}
	// Its access token is gone: no pull, no push.
	e.want(e.do("GET", vaultPath(protocol.PathItems, phone.vaultID)+"?since=0", phone.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.push(phone, rec(recID(1), `{"`+devPhone+`":1}`, 10)), 401, protocol.CodeUnauthorized)
	// Its refresh token is gone.
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: phone.refresh}), 401, protocol.CodeUnauthorized)
	// A fresh key login with its device ID: DEVICE_REVOKED, no tokens.
	e.want(e.loginAs(phone), 403, protocol.CodeDeviceRevoked)
	// The Mac is untouched; "Join again" = a new device ID, which works.
	e.pull(mac, 0)
	devAgain := newID()
	again := e.as(mac, devAgain)
	e.setTokens(again, e.loginAs(again))
	if got := e.devices(again); len(got) != 3 || got[2].DeviceID != devAgain || got[2].Revoked {
		t.Fatalf("devices after join again = %+v", got)
	}
	// After Join again the old ID stays signed out (its row is what refuses it, so it is
	// never removed): its old refresh token and a fresh key login with it are still
	// refused, and the new device keeps working.
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: phone.refresh}), 401, protocol.CodeUnauthorized)
	e.want(e.loginAs(phone), 403, protocol.CodeDeviceRevoked)
	if got := e.devices(again); got[1].DeviceID != devPhone || !got[1].Revoked {
		t.Fatalf("old device after join again = %+v", got)
	}
	e.pull(again, 0)
	// Revoking again changes nothing, but the same signed request can't be sent twice.
	again2 := e.revokeReq(mac, devPhone)
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, again2), 204, "")
	e.want(e.do("POST", revokePath(mac.vaultID, devPhone), mac.access, again2), 403, protocol.CodeForbidden)
}

func TestDeviceRevokesItself(t *testing.T) {
	e := newEnv(t)
	mac := e.newDevice()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(mac, e.newInvite())), 201, "")
	e.setTokens(mac, e.loginAs(mac))
	phone := e.as(mac, newID())
	e.setTokens(phone, e.loginAs(phone))

	e.want(e.do("POST", revokePath(phone.vaultID, phone.id), phone.access, e.revokeReq(phone, phone.id)), 204, "")
	e.want(e.do("GET", vaultPath(protocol.PathItems, phone.vaultID)+"?since=0", phone.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.loginAs(phone), 403, protocol.CodeDeviceRevoked)
	if got := e.devices(mac); len(got) != 2 || got[0].Revoked || !got[1].Revoked {
		t.Fatalf("devices = %+v", got)
	}
	e.pull(mac, 0)
}

func TestDevicesLastSeenMovesOnRefresh(t *testing.T) {
	e := newEnv(t)
	d := e.newDevice()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, e.newInvite())), 201, "")
	e.setTokens(d, e.loginAs(d))
	e.clock.Add(49 * time.Hour)
	e.setTokens(d, e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: d.refresh}))
	if got := e.devices(d); len(got) != 1 || got[0].CreatedDay != "2026-12-17" || got[0].LastSeenDay != "2026-12-19" {
		t.Fatalf("devices = %+v", got)
	}
}

func TestDevicesLoginBodiesAreStrict(t *testing.T) {
	e := newEnv(t)
	d := e.newDevice()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, e.newInvite())), 201, "")
	// A signature for another device ID is refused.
	req := e.loginReq(e.as(d, newID()), e.nonce(d.vaultID), testOrigin)
	req.DeviceID = d.id
	e.want(e.do("POST", protocol.PathLogin, "", req), 401, protocol.CodeUnauthorized)
	// A missing or malformed device ID.
	for _, id := range []string{"", strings.ToUpper(d.id)} {
		req = e.loginReq(d, e.nonce(d.vaultID), testOrigin)
		req.DeviceID = id
		e.want(e.do("POST", protocol.PathLogin, "", req), 401, protocol.CodeUnauthorized)
	}
	// Missing or extra keys.
	e.want(e.doCT("POST", protocol.PathLogin, protocol.ContentTypeJSON,
		[]byte(`{"nonce":"x","signature":"y","vaultId":"`+d.vaultID+`"}`)), 400, protocol.CodeBadRequest)
	e.want(e.doCT("POST", protocol.PathLogin, protocol.ContentTypeJSON,
		[]byte(`{"deviceId":"`+d.id+`","extra":1,"nonce":"x","signature":"y","vaultId":"`+d.vaultID+`"}`)), 400, protocol.CodeBadRequest)
	// No device row was made by any refused try.
	e.setTokens(d, e.loginAs(d))
	if got := e.devices(d); len(got) != 1 {
		t.Fatalf("devices = %+v", got)
	}
}
