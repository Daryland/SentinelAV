/*
 * Sentinel AV — Suspicious Script YARA Rules
 * Detects encoded payloads, downloaders, and script-based threats
 */

rule Powershell_Encoded_Command
{
    meta:
        description = "Detects PowerShell with encoded command execution"
        severity = "High"
        category = "downloader"
    strings:
        $ps1 = "powershell" ascii nocase
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $enc3 = "-e " ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
        $nop = "-NoProfile" ascii nocase
        $bypass = "ExecutionPolicy Bypass" ascii nocase
    condition:
        $ps1 and (2 of ($enc*, $hidden, $nop, $bypass))
}

rule VBScript_Shell_Execution
{
    meta:
        description = "Detects VBScript with shell execution capabilities"
        severity = "High"
        category = "trojan"
    strings:
        $wsh1 = "WScript.Shell" ascii nocase
        $wsh2 = "Shell.Application" ascii nocase
        $create1 = "CreateObject" ascii nocase
        $run1 = ".Run(" ascii nocase
        $exec1 = ".Exec(" ascii nocase
        $shell1 = "cmd.exe" ascii nocase
        $shell2 = "powershell" ascii nocase
    condition:
        ($wsh1 or $wsh2) and $create1 and ($run1 or $exec1) and ($shell1 or $shell2)
}

rule Macro_AutoExec_Downloader
{
    meta:
        description = "Detects Office macros with auto-execution and download capability"
        severity = "Critical"
        category = "dropper"
    strings:
        $auto1 = "AutoOpen" ascii
        $auto2 = "Auto_Open" ascii
        $auto3 = "Document_Open" ascii
        $auto4 = "Workbook_Open" ascii
        $dl1 = "XMLHTTP" ascii nocase
        $dl2 = "WinHttpRequest" ascii nocase
        $dl3 = "Msxml2.XMLHTTP" ascii nocase
        $dl4 = "URLDownloadToFile" ascii
    condition:
        (1 of ($auto*)) and (1 of ($dl*))
}

rule LNK_Suspicious_Target
{
    meta:
        description = "Detects LNK files pointing to suspicious system executables"
        severity = "Medium"
        category = "lnk_abuse"
    strings:
        $lnk_magic = { 4C 00 00 00 }
        $cmd = "cmd.exe" ascii nocase
        $ps = "powershell.exe" ascii nocase
        $wscript = "wscript.exe" ascii nocase
        $mshta = "mshta.exe" ascii nocase
    condition:
        $lnk_magic at 0 and (1 of ($cmd, $ps, $wscript, $mshta))
}
