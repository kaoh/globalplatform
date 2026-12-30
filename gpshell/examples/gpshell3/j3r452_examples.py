"""Contact-card examples run with the smoke runner's protected session and journal."""
import secrets

SD = "D4D4D4D4D4010101"
PACKAGE = "D0D1D2D3D4D501"
APP = PACKAGE + "01"


def install(run, cap):
    run.create((PACKAGE, APP), "install", capFile=str(cap))


def open_test_domain(run, privileges):
    run.create((SD,), "install_sd", loadFile="A0000001515350", module="A000000151535041",
               privileges=privileges, instanceAid=SD)
    run.open(SD)
    key = secrets.token_hex(16)
    run.client.call("put_auth", keySetVersion=0, newKeySetVersion=1, type="aes", key=key)
    run.open(SD, dict(scp="scp03", keySetVersion=1, key=key))
    run.record["domainPersonalized"] = True
    run.save()


def dap(run, cap):
    digest = run.client.offline("hash", "--sha256", str(cap))
    signature = run.client.offline("sign-dap", "ecc", digest, "private.pem")
    open_test_domain(run, "dap-verif,mandated-dap")
    run.client.call("put_dap_key", keySetVersion=0, newKeySetVersion=0x73,
                    keyType="ecc", pem="public.pem")
    # The ISD manages the load. The DAP block identifies the verifying domain.
    run.open()
    print("DAP: loading signed HelloWorld CAP through the ISD", flush=True)
    run.create((PACKAGE,), "install", loadOnly=True, capFile=str(cap),
               hash=digest, dap=signature, dapSd=SD)
    print("DAP: creating HelloWorld instance", flush=True)
    run.create((APP,), "install", installOnly=True, loadFile=PACKAGE, module=APP, applet=APP)


def dm(run, cap):
    digest = run.client.offline("hash", "--sha256", str(cap))
    load = run.client.offline("sign-load-token", str(cap), SD, digest, "private.pem")
    token = run.client.offline("sign-install-token", PACKAGE, APP, APP, "private.pem")
    run.create((0x70,), "put_dm_token", keySetVersion=0, newKeySetVersion=0x70,
               tokenType="ecc", pem="public.pem")
    run.create((0x71,), "put_dm_receipt", keySetVersion=0, newKeySetVersion=0x71,
               receiptType="aes", key=secrets.token_hex(32))
    open_test_domain(run, "delegated-mgmt")
    run.create((PACKAGE, APP), "install", capFile=str(cap), hash=digest,
               loadToken=load, installToken=token)


EXAMPLES = {"install": install, "dap": dap, "dm": dm}
