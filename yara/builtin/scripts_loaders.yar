// Built-in ADSIEM rule pack: script loaders and reverse shells.

rule ADSIEM_Script_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute cradle (IEX of a downloaded string), as droppers and loaders use. Medium: official installers (Chocolatey) use the same line"
        severity = "medium"
        mitre = "T1059.001"
    strings:
        $iex = /(IEX|Invoke-Expression)\s*\(?\s*\(?\s*New-Object\s+(System\.)?Net\.WebClient\)?\s*\.\s*Download(String|Data)\s*\(/ nocase
        $iwr = /(IEX|Invoke-Expression)\s*\(?\s*\(?\s*(Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\s/ nocase
    condition:
        filesize < 2MB and any of them
}

rule ADSIEM_Script_PowerShell_AMSI_Bypass
{
    meta:
        description = "PowerShell AMSI bypass: amsiInitFailed set through reflection"
        severity = "high"
        mitre = "T1562.001"
    strings:
        $a1 = "AmsiUtils" ascii wide nocase
        $a2 = "amsiInitFailed" ascii wide nocase
        $r1 = "GetField" ascii wide nocase
        $r2 = "NonPublic" ascii wide nocase
    condition:
        filesize < 2MB and $a1 and $a2 and 1 of ($r*)
}

rule ADSIEM_Script_Reverse_Shell_OneLiner
{
    meta:
        description = "Reverse shell one-liner (bash /dev/tcp, nc -e, socat exec, python/perl socket + pty)"
        severity = "high"
        mitre = "T1059.004"
    strings:
        $b = /bash\s+-i\s+>&?\s*\/dev\/tcp\/[0-9a-zA-Z.\-]{3,64}\/[0-9]{1,5}/
        $n = /\bnc(at)?\s+(-[a-z]*e|--exec)\s+\/bin\/(ba)?sh/
        $s = /socat\s+.{0,40}exec:['"]?\/bin\/(ba)?sh/ nocase
        $p1 = "socket.socket(socket.AF_INET" ascii
        $p2 = "pty.spawn(" ascii
        $p3 = "subprocess.call([\"/bin/sh\"" ascii
        $pl = /perl\s+-e\s+['"]use Socket;/
    condition:
        filesize < 1MB and ($b or $n or $s or $pl or ($p1 and ($p2 or $p3)))
}

rule ADSIEM_VBA_Win32_Shellcode_Loader
{
    meta:
        description = "Office macro declaring Win32 memory APIs to run shellcode inside the Office process: an allocation, a copy and a thread or callback, as the Cobalt Strike and Metasploit macro templates do (Defender ASR: Block Win32 API calls from Office macros)"
        severity = "high"
        mitre = "T1059.005"
    strings:
        $declare = /Declare\s+(PtrSafe\s+)?(Function|Sub)/ nocase
        $lib = /Lib\s+"kernel32(\.dll)?"/ nocase
        $alloc1 = "VirtualAlloc" nocase
        $alloc2 = "VirtualProtect" nocase
        $alloc3 = "NtAllocateVirtualMemory" nocase
        $copy1 = "RtlMoveMemory" nocase
        $copy2 = "RtlCopyMemory" nocase
        $copy3 = "WriteProcessMemory" nocase
        $run1 = "CreateThread" nocase
        $run2 = "CreateRemoteThread" nocase
        $run3 = "QueueUserAPC" nocase
        $run4 = "EnumSystemCodePages" nocase
        $run5 = "EnumWindows" nocase
        $run6 = "CallWindowProc" nocase
        $run7 = "EnumDateFormats" nocase
    condition:
        filesize < 4MB and $declare and $lib and any of ($alloc*) and any of ($copy*) and any of ($run*)
}
