import "pe"

rule Mal_WIN_Kima_Keylogger_PE {
        meta:
                description = "Use to detect KimaLogger."
                author = "Phatcharadol Thangplub"
                date = "12-16-2026"
                reference = "https://asec.ahnlab.com/en/87554/"

        strings:
                $s1 = "KLogExe" fullword wide
                $s2 = "KLOGEXE" fullword wide
                $s3 = "gNorton_BreakHelper613" fullword wide
                
                /*
                        Manual Caesar Cipher Deobfuscation
                */
                $hex1 = { 4? 83 7? ?? 00 4? 89 6c [2] 4? 89 74 [2] 4? 89 7c [2] 0f 85 [4] 
                        4? 8b ?? 4? 8b ?? e8 [4] 4? 8b ?? 4? 8b f8 e8 [4] 4? 8b f0 4? 
                        85 ff 0f 84 [4] 4? 8b cf 4? 85 c0 0f 84 [4] 4? 80 3f 00 74 ?? 
                        0f 1f 80 00 00 00 00 fe 09 80 79 01 00 4? 8d 49 01 75 ?? 80 
                        38 00 74 ?? fe 08 80 78 01 00 4? 8d 40 01 75 ?? 33 ff 8b f7 }

                /*
                        WebKit Boundary Random String Generation
                */
                $hex2 = { 4? ff c3 66 83 3c 58 00 75 ?? bf 10 00 00 00 e8 [4] 4? 8d 05 
                        [4] 4? 8d ?? ?4 20 99 f7 fb 4? 63 c2 ba 0a 00 00 00 4? 0f b7 
                        4c 44 40 e8 [4] 4? 8d ?? ?4 20 ba 04 01 00 00 4? 8b ce e8 [4] 
                        4? ff cf 75 ?? 8d 47 01 }

        condition:
                (pe.is_pe and pe.is_64bit()) and (filesize >= 200KB and filesize <= 300KB) and all of them
}