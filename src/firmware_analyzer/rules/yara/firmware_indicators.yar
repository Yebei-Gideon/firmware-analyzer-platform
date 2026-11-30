// src/firmware_analyzer/rules/yara/firmware_indicators.yar
rule Embedded_Private_Key_Header {
    meta:
        description = "Detects PEM-encoded cryptographic private keys"
        severity = "CRITICAL"
        category = "SECRET"
    strings:
        $pem1 = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $pem2 = "-----BEGIN EC PRIVATE KEY-----" ascii
        $pem3 = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
        $pem4 = "-----BEGIN PRIVATE KEY-----" ascii
    condition:
        any of them
}

rule Hardcoded_Dropbear_Authorized_Keys {
    meta:
        description = "Detects pre-baked SSH authorized_keys entries in firmware rootfs"
        severity = "HIGH"
        category = "CONFIGURATION"
    strings:
        $ssh_rsa = "ssh-rsa AAAA" ascii
        $ssh_ed25519 = "ssh-ed25519 AAAA" ascii
        $ecdsa = "ecdsa-sha2-nistp256 AAAA" ascii
    condition:
        any of them
}

rule Backdoor_Shell_Bind_Pattern {
    meta:
        description = "Detects netcat / socat reverse or bind shell invocations in scripts or binaries"
        severity = "HIGH"
        category = "YARA"
    strings:
        $nc1 = "nc -l -p" ascii
        $nc2 = "nc -e /bin/sh" ascii
        $nc3 = "nc -e /bin/ash" ascii
        $socat = "socat TCP-LISTEN:" ascii
    condition:
        any of them
}