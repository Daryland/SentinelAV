/*
 * Sentinel AV — Generic Ransomware YARA Rules
 * Detection patterns for common ransomware behaviors
 */

rule Ransomware_VSSDelete_Command
{
    meta:
        description = "Detects shadow copy deletion commands used by ransomware"
        severity = "Critical"
        category = "ransomware"
    strings:
        $vss1 = "vssadmin delete shadows" ascii nocase
        $vss2 = "vssadmin.exe delete" ascii nocase
        $bcdedit = "bcdedit /set {default} recoveryenabled no" ascii nocase
        $wbadmin = "wbadmin delete catalog" ascii nocase
    condition:
        any of ($vss1, $vss2, $bcdedit, $wbadmin)
}

rule Ransomware_Extension_Change_Pattern
{
    meta:
        description = "Detects common ransomware encrypted file extensions in strings"
        severity = "High"
        category = "ransomware"
    strings:
        $ext1 = ".locked" ascii
        $ext2 = ".encrypted" ascii
        $ext3 = ".crypted" ascii
        $ext4 = ".crypt" ascii
        $ext5 = "DECRYPT_INSTRUCTIONS" ascii nocase
        $ext6 = "YOUR_FILES_ARE_ENCRYPTED" ascii nocase
        $ext7 = "HOW_TO_RECOVER" ascii nocase
    condition:
        2 of ($ext*)
}

rule Ransomware_CryptoAPI_Usage
{
    meta:
        description = "Detects use of Windows CryptoAPI functions typical of ransomware"
        severity = "Medium"
        category = "ransomware"
    strings:
        $crypt1 = "CryptEncrypt" ascii
        $crypt2 = "CryptGenKey" ascii
        $crypt3 = "CryptAcquireContext" ascii
        $ransom_note = "bitcoin" ascii nocase
        $ransom_note2 = "tor browser" ascii nocase
    condition:
        (2 of ($crypt*)) and (1 of ($ransom_note*))
}
