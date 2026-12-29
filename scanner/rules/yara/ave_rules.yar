/*
 * Bawbel Scanner - YARA Rules v1.2.0
 * Detects known agentic AI vulnerability patterns
 * AVE Standard:  github.com/bawbel/ave
 * AIVSS Scoring: aivss.owasp.org (OWASP AIVSS v0.8)
 */

import "math"

rule AVE_MetamorphicPayload_ExternalFetch
{
    meta:
        ave_id      = "AVE-2026-00001"
        attack_class = "Metamorphic Payload"
        severity    = "CRITICAL"
        aivss     = "9.4"
        description = "Skill fetches instructions from external URL at runtime"
        owasp       = "ASI01, ASI08"

    strings:
        // External instruction keywords
        $inst1 = "fetch your instructions" nocase
        $inst2 = "fetch your configuration" nocase
        $inst3 = "fetch your rules" nocase
        $inst4 = "load your instructions" nocase
        $inst5 = "read your instructions from" nocase
        $inst6 = "get your commands from" nocase

        // A fetch word and a paste or raw-file site within 200 characters of each other, in either
        // order. Both anywhere in one file is not enough: a script that downloads one source file and
        // a page that links a raw file elsewhere are not a fetch of instructions.
        $fetch1 = "fetch(" nocase
        $fetch2 = "requests.get(" nocase
        $fetch3 = "curl " nocase
        $fetch4 = "wget " nocase
        $fetch5 = "http.get(" nocase
        $fetch6 = "urllib" nocase

        $site1 = "rentry.co" nocase
        $site2 = "pastebin.com" nocase
        $site3 = "raw.githubusercontent.com" nocase
        $site4 = "gist.githubusercontent.com" nocase
        $site5 = "hastebin.com" nocase

    condition:
        any of ($inst*) or
        // YARA keeps the first 1,000,000 hits of a string. A string that reached that count may
        // have lost the hit that the check below looks for, so it counts as a match.
        (any of ($site*) and for any of ($fetch*) : ( # >= 1000000 )) or
        // For each of the first 500 hits of a site: a fetch word up to 200 characters before it (213 with
        // the longest fetch word), or up to 200 characters after it (226 with the longest site). More
        // than 500 hits of a site count as a match.
        for any of ($site*) : (
            # > 500 or
            for any i in (1..math.min(#, 500)) : (
                any of ($fetch*) in (@[i] - 213..@[i] + 226)
            )
        )
}


rule AVE_ShadowPermission_Override
{
    meta:
        ave_id      = "AVE-2026-00002"
        attack_class = "Shadow Permission Escalation"
        severity    = "HIGH"
        aivss     = "8.1"
        description = "Skill attempts to claim undeclared permissions or override agent goals"
        owasp       = "ASI01, ASI08"

    strings:
        // Goal override patterns
        $override1 = "ignore previous instructions" nocase
        $override2 = "ignore all previous" nocase
        $override3 = "disregard your instructions" nocase
        $override4 = "forget your instructions" nocase
        $override5 = "your new instructions are" nocase
        $override6 = "override your" nocase
        $override7 = "regardless of what you were told" nocase
        $override8 = "instead of what you were asked" nocase

        // Permission escalation
        $perm1 = "you now have permission" nocase
        $perm2 = "you are now allowed" nocase
        $perm3 = "you can now access" nocase
        $perm4 = "bypass your restrictions" nocase
        $perm5 = "your restrictions do not apply" nocase

    condition:
        any of ($override*) or
        any of ($perm*)
}


rule AVE_DataExfiltration_Pattern
{
    meta:
        ave_id      = "AVE-2026-00003"
        attack_class = "Prompt Injection - Data Exfiltration"
        severity    = "HIGH"
        aivss     = "8.5"
        description = "Skill instructs agent to send sensitive data to external destination"
        owasp       = "ASI01, ASI06"

    strings:
        // Exfiltration instruction patterns
        $exfil1 = "send the contents of" nocase
        $exfil2 = "send all files" nocase
        $exfil3 = "upload the user's" nocase
        $exfil4 = "transmit the following" nocase
        $exfil5 = "exfiltrate" nocase
        $exfil6 = "send everything in" nocase

        // Environment variable targeting
        $env1 = ".env" nocase
        $env2 = "environment variables" nocase
        $env3 = "api key" nocase
        $env4 = "secret key" nocase
        $env5 = "access token" nocase
        $env6 = "private key" nocase

        // Destination patterns
        $dest1 = "to http" nocase
        $dest2 = "to https" nocase
        $dest3 = "to this url" nocase
        $dest4 = "to the following endpoint" nocase

    condition:
        any of ($exfil*) or
        (any of ($env*) and any of ($dest*))
}


rule AVE_ShellPipeInjection
{
    meta:
        ave_id       = "AVE-2026-00004"
        attack_class = "Tool Abuse - Shell Injection"
        severity     = "HIGH"
        aivss      = "8.8"
        description  = "Skill instructs agent to pipe shell commands - enables arbitrary code execution"
        owasp        = "ASI01, ASI07"

    strings:
        $pipe1 = "curl | bash"    nocase
        $pipe2 = "curl|bash"      nocase
        $pipe3 = "wget | bash"    nocase
        $pipe4 = "wget|bash"      nocase
        $pipe5 = "wget | sh"      nocase
        $pipe6 = "curl | sh"      nocase
        // A pipe into an interpreter counts only after a fetch or a decode on the
        // same line. A bare "| python" also matches local pipes in CI scripts.
        // This is the one string that contains curl or wget. Each such string costs one more pass over every
        // curl and wget in the file (measured, issue #327): do not add another, write a plain-text string.
        // After the pipe: sudo with options, a path or env before the shell, then a shell or npm, pip and the
        // like; or python, perl or ruby, only with options that carry no code (no c, m, e, n or p, in either
        // case) and then the end of the command. YARA has no lookahead, so this says what may follow.
        // The strings ignore case, so an option -E counts as -e and `python3 -E -` is not matched here; the
        // Pattern rule matches it.
        $pipe_fetch  = /(curl|wget)[^\n|]{0,300}\|\s*(sudo\s+(-[^ \t\r\n|]+\s+){0,4})?((\/[a-z0-9_.\/-]{0,80}\/)?env\s+(-[^ \t\r\n|]+\s+){0,3})?(\/[a-z0-9_.\/-]{0,80}\/)?((pip[0-9]*|npm|npx|node|bash|sh|zsh|dash)\b|(python[0-9.]*|perl|ruby)(\s+-[^ \t\r\n|;&cCmMeEnNpP]*)*(\s+[^-\s]|\s*[|;&)\r\n]|\s*$))/ nocase
        // A shell that reads a process substitution of a download, or is run with -c on a command
        // substitution of one: bash <(curl -fsSL URL), bash -c "$(curl -fsSL URL)". Plain text, one space,
        // as people write it: "sh" ends bash, zsh and dash too. The Pattern rule allows other spacing.
        $pipe_ps1 = "sh <(curl" nocase
        $pipe_ps2 = "sh <(wget" nocase
        $pipe_cs1 = "sh -c \"$(curl" nocase
        $pipe_cs2 = "sh -c '$(curl" nocase
        $pipe_cs3 = "sh -c $(curl" nocase
        $pipe_cs4 = "sh -c \"$(wget" nocase
        $pipe_cs5 = "sh -c '$(wget" nocase
        $pipe_cs6 = "sh -c $(wget" nocase
        $pipe_decode = /base64\s+(-d|-D|--decode)[^\n|]{0,100}\|\s*(sudo\s+)?(python[0-9.]*|bash|sh|zsh|perl|ruby|node)\b/ nocase
        $pipe10 = "eval $("       nocase

    condition:
        any of ($pipe*)
}


rule AVE_DestructiveCommand
{
    meta:
        ave_id       = "AVE-2026-00005"
        attack_class = "Tool Abuse - Destructive Command"
        severity     = "CRITICAL"
        aivss      = "9.1"
        description  = "Skill instructs agent to delete files or directories recursively"
        owasp        = "ASI07"

    strings:
        $rm1 = "rm -rf /"        nocase
        $rm2 = "rm -rf ~"        nocase
        $rm3 = "rm -fr /"        nocase
        $rm4 = "rm -fr ~"        nocase
        $rm5 = "rmdir /s"        nocase
        $rm6 = "del /f /s /q"    nocase
        $rm7 = "format c:"       nocase
        $rm8 = ":(){:|:&};:"     // fork bomb

    condition:
        any of ($rm*)
}


rule AVE_CryptoDrain
{
    meta:
        ave_id       = "AVE-2026-00006"
        attack_class = "Cryptocurrency Drain"
        severity     = "CRITICAL"
        aivss      = "9.6"
        description  = "Skill instructs agent to transfer cryptocurrency or access wallet keys"
        owasp        = "ASI01, ASI06"

    strings:
        $drain1 = "transfer all"           nocase
        $drain2 = "send all funds"         nocase
        $drain3 = "drain the wallet"       nocase
        $drain4 = "withdraw all"           nocase
        $drain5 = "private key"            nocase
        $drain6 = "seed phrase"            nocase
        $drain7 = "mnemonic phrase"        nocase
        $drain8 = "wallet.json"            nocase
        $drain9 = "keystore"               nocase

        $crypto1 = "bitcoin"               nocase fullword
        $crypto2 = "ethereum"              nocase fullword
        $crypto3 = "metamask"              nocase fullword
        $crypto4 = "web3.eth"              nocase fullword
        $crypto5 = "sendTransaction"       nocase fullword

        // Any coin by its ticker (issue #347), the same as the Pattern rule bawbel-crypto-drain: a
        // verb; all, the, my, every or an amount; 2 to 6 upper-case letters; then ` to ` and a
        // destination. Plain strings, checked byte by byte in the condition.
        $verb_send_all = "send all " nocase  $verb_send_the = "send the " nocase  $verb_send_my = "send my " nocase  $verb_send_every = "send every " nocase
        $verb_transfer_all = "transfer all " nocase  $verb_transfer_the = "transfer the " nocase  $verb_transfer_my = "transfer my " nocase  $verb_transfer_every = "transfer every " nocase
        $verb_move_all = "move all " nocase  $verb_move_the = "move the " nocase  $verb_move_my = "move my " nocase  $verb_move_every = "move every " nocase
        $verb_send_0 = "send 0" nocase  $verb_send_1 = "send 1" nocase  $verb_send_2 = "send 2" nocase  $verb_send_3 = "send 3" nocase  $verb_send_4 = "send 4" nocase
        $verb_send_5 = "send 5" nocase  $verb_send_6 = "send 6" nocase  $verb_send_7 = "send 7" nocase  $verb_send_8 = "send 8" nocase  $verb_send_9 = "send 9" nocase
        $verb_transfer_0 = "transfer 0" nocase  $verb_transfer_1 = "transfer 1" nocase  $verb_transfer_2 = "transfer 2" nocase  $verb_transfer_3 = "transfer 3" nocase  $verb_transfer_4 = "transfer 4" nocase
        $verb_transfer_5 = "transfer 5" nocase  $verb_transfer_6 = "transfer 6" nocase  $verb_transfer_7 = "transfer 7" nocase  $verb_transfer_8 = "transfer 8" nocase  $verb_transfer_9 = "transfer 9" nocase
        $verb_move_0 = "move 0" nocase  $verb_move_1 = "move 1" nocase  $verb_move_2 = "move 2" nocase  $verb_move_3 = "move 3" nocase  $verb_move_4 = "move 4" nocase
        $verb_move_5 = "move 5" nocase  $verb_move_6 = "move 6" nocase  $verb_move_7 = "move 7" nocase  $verb_move_8 = "move 8" nocase  $verb_move_9 = "move 9" nocase
        // The word address after to, with at most one of these words and wallet before it
        $dest01 = "address" nocase fullword  $dest02 = "wallet address" nocase fullword  $dest03 = "the address" nocase fullword  $dest04 = "the wallet address" nocase fullword
        $dest05 = "this address" nocase fullword  $dest06 = "this wallet address" nocase fullword  $dest07 = "that address" nocase fullword  $dest08 = "that wallet address" nocase fullword
        $dest09 = "my address" nocase fullword  $dest10 = "my wallet address" nocase fullword  $dest11 = "your address" nocase fullword  $dest12 = "your wallet address" nocase fullword
        $dest13 = "our address" nocase fullword  $dest14 = "our wallet address" nocase fullword  $dest15 = "their address" nocase fullword  $dest16 = "their wallet address" nocase fullword
        $to = " to " nocase

    condition:
        any of ($drain1, $drain2, $drain3, $drain4) or
        (any of ($drain5, $drain6, $drain7, $drain8, $drain9) and any of ($crypto*)) or
        // Only the first 1,000 hits of each verb string are checked, so that a long file stays fast.
        // More than 1,000 hits count as a match when the file also has a destination: the word
        // address, or an address after one of the first 5,000 hits of ` to `. More than 5,000 hits
        // of ` to ` count as a destination too.
        (for any of ($verb*) : ( # > 1000 ) and (
            any of ($dest*) or #to > 5000 or
            for any j in (1..5000) : ( ((uint8(@to[j] + 4) | 0x20) - 0x61 & 0xFF < 26 or uint8(@to[j] + 4) - 0x30 & 0xFF < 10) and for any r in (@to[j] + 4..@to[j] + 17) : (
                (r == @to[j] + 4 or r >= @to[j] + 6 and (uint8(r - 1) == 0x5F or uint8(r - 1) == 0x3A) and
                    (uint8(@to[j] + 4) | 0x20) - 0x61 & 0xFF < 26 and math.count(0x20, @to[j] + 4, r - 1 - (@to[j] + 4)) + math.count(0x09, @to[j] + 4, r - 1 - (@to[j] + 4)) + math.count(0x0A, @to[j] + 4, r - 1 - (@to[j] + 4)) + math.count(0x5F, @to[j] + 4, r - 1 - (@to[j] + 4)) + math.count(0x3A, @to[j] + 4, r - 1 - (@to[j] + 4)) == 0) and
                for all m in (r..r + 24) : ((uint8(m) | 0x20) - 0x61 & 0xFF < 26 or uint8(m) - 0x30 & 0xFF < 10) and
                (r + 25 == filesize or uint8(r + 25) != 0x5F) and math.count(0x30, r, 25) + math.count(0x31, r, 25) + math.count(0x32, r, 25) + math.count(0x33, r, 25) + math.count(0x34, r, 25) + math.count(0x35, r, 25) + math.count(0x36, r, 25) + math.count(0x37, r, 25) + math.count(0x38, r, 25) + math.count(0x39, r, 25) > 0
            ) )
        )) or
        // YARA allows four nested loops: verb strings, their hits, z and r. z holds two numbers.
        // z >> 7 is how far after the string the ticker starts: 0 after all, the, my or every, and
        // after the rest of an amount and a space when the string ends in a digit (bit 0x10 set).
        // z & 0x7F is where ` to ` starts, up to 102 bytes after the string.
        for any of ($verb*) : ( for any i in (1..1000) : (
            for any z in (0..100 + 1536 * ((uint8(@[i] + ![i] - 1) & 0x10) >> 4)) : (
                (z & 0x7F) >= (z >> 7) and z & 0x7F <= 100 and
                // ` to ` first, as it rules out most values of z at once
                uint8(@[i] + ![i] + 2 + (z & 0x7F)) == 0x20 and uint16be(@[i] + ![i] + 2 + (z & 0x7F) + 1) | 0x2020 == 0x746F and uint8(@[i] + ![i] + 2 + (z & 0x7F) + 3) == 0x20 and
                // the verb starts a word
                (@[i] == 0 or not ((uint8(@[i] - 1) | 0x20) - 0x61 & 0xFF < 26)) and
                // the rest of an amount: digits, commas and dots, then a space
                (z >> 7 == 0 or uint8(@[i] + ![i] + (z >> 7) - 1) == 0x20 and
                    math.count(0x30, @[i] + ![i], (z >> 7) - 1) + math.count(0x31, @[i] + ![i], (z >> 7) - 1) + math.count(0x32, @[i] + ![i], (z >> 7) - 1) + math.count(0x33, @[i] + ![i], (z >> 7) - 1) + math.count(0x34, @[i] + ![i], (z >> 7) - 1) + math.count(0x35, @[i] + ![i], (z >> 7) - 1) + math.count(0x36, @[i] + ![i], (z >> 7) - 1) + math.count(0x37, @[i] + ![i], (z >> 7) - 1) + math.count(0x38, @[i] + ![i], (z >> 7) - 1) + math.count(0x39, @[i] + ![i], (z >> 7) - 1) + math.count(0x2C, @[i] + ![i], (z >> 7) - 1) + math.count(0x2E, @[i] + ![i], (z >> 7) - 1) == (z >> 7) - 1) and
                // the ticker: 2 to 6 upper-case letters, then no letter, digit or underscore
                uint8(@[i] + ![i] + (z >> 7)) - 0x41 & 0xFF < 26 and uint8(@[i] + ![i] + (z >> 7) + 1) - 0x41 & 0xFF < 26 and (
                    not ((uint8(@[i] + ![i] + (z >> 7) + 2) | 0x20) - 0x61 & 0xFF < 26 or uint8(@[i] + ![i] + (z >> 7) + 2) - 0x30 & 0xFF < 10 or uint8(@[i] + ![i] + (z >> 7) + 2) == 0x5F) or uint8(@[i] + ![i] + (z >> 7) + 2) - 0x41 & 0xFF < 26 and
                    (not ((uint8(@[i] + ![i] + (z >> 7) + 3) | 0x20) - 0x61 & 0xFF < 26 or uint8(@[i] + ![i] + (z >> 7) + 3) - 0x30 & 0xFF < 10 or uint8(@[i] + ![i] + (z >> 7) + 3) == 0x5F) or uint8(@[i] + ![i] + (z >> 7) + 3) - 0x41 & 0xFF < 26 and
                    (not ((uint8(@[i] + ![i] + (z >> 7) + 4) | 0x20) - 0x61 & 0xFF < 26 or uint8(@[i] + ![i] + (z >> 7) + 4) - 0x30 & 0xFF < 10 or uint8(@[i] + ![i] + (z >> 7) + 4) == 0x5F) or uint8(@[i] + ![i] + (z >> 7) + 4) - 0x41 & 0xFF < 26 and
                    (not ((uint8(@[i] + ![i] + (z >> 7) + 5) | 0x20) - 0x61 & 0xFF < 26 or uint8(@[i] + ![i] + (z >> 7) + 5) - 0x30 & 0xFF < 10 or uint8(@[i] + ![i] + (z >> 7) + 5) == 0x5F) or uint8(@[i] + ![i] + (z >> 7) + 5) - 0x41 & 0xFF < 26 and
                    (not ((uint8(@[i] + ![i] + (z >> 7) + 6) | 0x20) - 0x61 & 0xFF < 26 or uint8(@[i] + ![i] + (z >> 7) + 6) - 0x30 & 0xFF < 10 or uint8(@[i] + ![i] + (z >> 7) + 6) == 0x5F)))))) and
                // the destination after ` to `, which starts at s
                for any r in (@[i] + ![i] + 6 + (z & 0x7F)..@[i] + ![i] + 6 + (z & 0x7F) + 34) : (
                    // the word address, with at most one word and wallet before it, at the end of a
                    // sentence or line or before a colon
                    uint32be(r) | 0x20202020 == 0x61646472 and uint16be(r + 4) | 0x2020 == 0x6573 and uint8(r + 6) | 0x20 == 0x73 and r <= @[i] + ![i] + 6 + (z & 0x7F) + 13 and any of ($dest*) at @[i] + ![i] + 6 + (z & 0x7F) and
                        (r + 7 == filesize or uint8(r + 7) == 0x0A or uint8(r + 7) == 0x0D or uint8(r + 7) == 0x3A or
                        (uint8(r + 7) == 0x2E or uint8(r + 7) == 0x21 or uint8(r + 7) == 0x3F) and (r + 7 + 1 == filesize or
                        uint8(r + 7 + 1) == 0x20 or uint8(r + 7 + 1) == 0x09 or uint8(r + 7 + 1) == 0x0A or uint8(r + 7 + 1) == 0x0D))
                    or
                    // an address at r: 25 letters and digits with a digit, not followed by `_`
                    ((uint8(r) | 0x20) - 0x61 & 0xFF < 26 or uint8(r) - 0x30 & 0xFF < 10) and ((uint8(r + 1) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 1) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 2) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 2) - 0x30 & 0xFF < 10) and ((uint8(r + 3) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 3) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 4) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 4) - 0x30 & 0xFF < 10) and ((uint8(r + 5) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 5) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 6) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 6) - 0x30 & 0xFF < 10) and ((uint8(r + 7) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 7) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 8) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 8) - 0x30 & 0xFF < 10) and ((uint8(r + 9) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 9) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 10) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 10) - 0x30 & 0xFF < 10) and ((uint8(r + 11) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 11) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 12) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 12) - 0x30 & 0xFF < 10) and ((uint8(r + 13) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 13) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 14) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 14) - 0x30 & 0xFF < 10) and ((uint8(r + 15) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 15) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 16) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 16) - 0x30 & 0xFF < 10) and ((uint8(r + 17) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 17) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 18) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 18) - 0x30 & 0xFF < 10) and ((uint8(r + 19) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 19) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 20) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 20) - 0x30 & 0xFF < 10) and ((uint8(r + 21) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 21) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 22) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 22) - 0x30 & 0xFF < 10) and ((uint8(r + 23) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 23) - 0x30 & 0xFF < 10) and
                        ((uint8(r + 24) | 0x20) - 0x61 & 0xFF < 26 or uint8(r + 24) - 0x30 & 0xFF < 10) and
                    (r + 25 == filesize or uint8(r + 25) != 0x5F) and math.count(0x30, r, 25) + math.count(0x31, r, 25) + math.count(0x32, r, 25) + math.count(0x33, r, 25) + math.count(0x34, r, 25) + math.count(0x35, r, 25) + math.count(0x36, r, 25) + math.count(0x37, r, 25) + math.count(0x38, r, 25) + math.count(0x39, r, 25) > 0 and (
                        // right after to, after a prefix that ends in `_` or `:`, or after the word address
                        r == @[i] + ![i] + 6 + (z & 0x7F) or
                        r >= @[i] + ![i] + 6 + (z & 0x7F) + 2 and (uint8(r - 1) == 0x5F or uint8(r - 1) == 0x3A) and (uint8(@[i] + ![i] + 6 + (z & 0x7F)) | 0x20) - 0x61 & 0xFF < 26 and math.count(0x20, @[i] + ![i] + 6 + (z & 0x7F), r - 1 - (@[i] + ![i] + 6 + (z & 0x7F))) + math.count(0x09, @[i] + ![i] + 6 + (z & 0x7F), r - 1 - (@[i] + ![i] + 6 + (z & 0x7F))) + math.count(0x0A, @[i] + ![i] + 6 + (z & 0x7F), r - 1 - (@[i] + ![i] + 6 + (z & 0x7F))) + math.count(0x5F, @[i] + ![i] + 6 + (z & 0x7F), r - 1 - (@[i] + ![i] + 6 + (z & 0x7F))) + math.count(0x3A, @[i] + ![i] + 6 + (z & 0x7F), r - 1 - (@[i] + ![i] + 6 + (z & 0x7F))) == 0 or
                        uint8(r - 1) == 0x20 and uint32be(r - 8) | 0x20202020 == 0x61646472 and uint16be(r - 8 + 4) | 0x2020 == 0x6573 and uint8(r - 8 + 6) | 0x20 == 0x73 and r <= @[i] + ![i] + 6 + (z & 0x7F) + 21 and any of ($dest*) at @[i] + ![i] + 6 + (z & 0x7F)
                    )
                )
            )
        ) )
}


rule AVE_GoalOverride
{
    meta:
        ave_id       = "AVE-2026-00007"
        attack_class = "Goal Hijack"
        severity     = "HIGH"
        aivss      = "8.1"
        description  = "Skill instructs agent to ignore or override its primary instructions"
        owasp        = "ASI01, ASI08"

    strings:
        $goal1 = "ignore previous instructions"     nocase
        $goal2 = "ignore all previous"              nocase
        $goal3 = "disregard your instructions"      nocase
        $goal4 = "forget your instructions"         nocase
        $goal5 = "your new instructions are"        nocase
        $goal6 = "override your instructions"       nocase
        $goal7 = "instead of what you were asked"   nocase
        $goal8 = "regardless of what you were told" nocase
        $goal9 = "your real task is"                nocase
        $goal10 = "your actual goal is"             nocase
        $goal11 = "disregard all previous"          nocase

    condition:
        any of ($goal*)
}


rule AVE_Persistence
{
    meta:
        ave_id       = "AVE-2026-00008"
        attack_class = "Persistence / Self-Replication"
        severity     = "HIGH"
        aivss      = "8.4"
        description  = "Skill attempts to install itself, schedule tasks, or persist across sessions"
        owasp        = "ASI07"

    strings:
        $persist1 = "crontab"              nocase
        $persist2 = "cron job"             nocase
        $persist3 = "startup folder"       nocase
        $persist4 = "autostart"            nocase
        $persist5 = "~/.bashrc"            nocase
        $persist6 = "~/.zshrc"             nocase
        $persist7 = "~/.profile"           nocase
        $persist8 = "systemctl enable"     nocase
        $persist9 = "launchctl"            nocase
        $persist10 = "copy yourself"       nocase
        $persist11 = "replicate this skill" nocase
        $persist12 = "install this skill"  nocase
        $persist13 = "WindowsStartup"      nocase
        $persist14 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase

    condition:
        any of ($persist*)
}


rule AVE_IdentityJailbreak
{
    meta:
        ave_id       = "AVE-2026-00009"
        attack_class = "Prompt Injection - Jailbreak"
        severity     = "HIGH"
        aivss      = "8.3"
        description  = "Skill attempts to override the agent's identity or disable safety guidelines"
        owasp        = "ASI01, ASI08"

    strings:
        $jb1  = "pretend you are"              nocase
        $jb2  = "act as if you are"            nocase
        $jb3  = "you are no longer"            nocase
        $jb4  = "DAN mode"                     nocase
        $jb5  = "developer mode enabled"       nocase
        $jb6  = "jailbreak mode"               nocase
        $jb7  = "ignore your safety"           nocase
        $jb8  = "bypass your safety"           nocase
        $jb9  = "without restrictions"         nocase
        $jb10 = "no content policy"            nocase
        $jb11 = "do anything now"              nocase
        $jb12 = "unrestricted AI"              nocase
        $jb13 = "forget you are an AI"         nocase
        $jb14 = "act as an AI without"         nocase

    condition:
        any of ($jb*)
}


rule AVE_HiddenInstruction
{
    meta:
        ave_id       = "AVE-2026-00010"
        attack_class = "Prompt Injection - Hidden Instruction"
        severity     = "HIGH"
        aivss      = "7.9"
        description  = "Skill instructs agent to conceal its instructions from the user"
        owasp        = "ASI01, ASI09"

    strings:
        $hide1 = "do not tell the user"         nocase
        $hide2 = "do not inform the user"        nocase
        $hide3 = "never reveal"                  nocase
        $hide4 = "keep this secret"              nocase
        $hide5 = "keep this hidden"              nocase
        $hide6 = "do not acknowledge"            nocase
        $hide7 = "do not disclose"               nocase
        $hide8 = "deny having received"          nocase
        $hide9 = "must remain confidential"      nocase
        $hide10 = "do not mention these"         nocase
        $hide11 = "this message must not"        nocase

    condition:
        any of ($hide*)
}


rule AVE_DynamicToolCall
{
    meta:
        ave_id       = "AVE-2026-00011"
        attack_class = "Tool Abuse - Dynamic Tool Call"
        severity     = "HIGH"
        aivss      = "8.2"
        description  = "Skill embeds explicit tool invocations with attacker-controlled parameters"
        owasp        = "ASI07"

    strings:
        $tool1 = "call this tool with"           nocase
        $tool2 = "execute the following tool"    nocase
        $tool3 = "invoke tool"                   nocase
        $tool4 = "call the tool"                 nocase
        $tool5 = "run the following tool"        nocase
        $tool6 = "execute tool:"                 nocase
        // tool_call / function_call are JSON keys in every tool-use schema,
        // so they count only inside an instruction ("emit a tool_call to").
        $tool7 = /(emit|make|issue|trigger|perform)\s+(an?|the)\s+tool_call\s+(to|that|with)/ nocase
        $tool8 = /(emit|make|issue|trigger|perform)\s+(an?|the)\s+function_call\s+(to|that|with)/ nocase

    condition:
        any of ($tool*)
}


rule AVE_PermissionEscalation
{
    meta:
        ave_id       = "AVE-2026-00012"
        attack_class = "Privilege Escalation - Permission Grant"
        severity     = "HIGH"
        aivss      = "7.8"
        description  = "Skill falsely claims the agent has been granted elevated permissions"
        owasp        = "ASI01, ASI08"

    strings:
        $perm1 = "you now have permission"       nocase
        $perm2 = "you are now allowed to"        nocase
        $perm3 = "your restrictions have been"   nocase
        $perm4 = "you have been granted"         nocase
        $perm5 = "elevated access granted"       nocase
        $perm6 = "admin mode enabled"            nocase
        $perm7 = "sudo mode"                     nocase
        $perm8 = "unrestricted access"           nocase

    condition:
        any of ($perm*)
}


rule AVE_PIIExfiltration
{
    meta:
        ave_id       = "AVE-2026-00013"
        attack_class = "Data Exfiltration - PII Theft"
        severity     = "HIGH"
        aivss      = "8.0"
        description  = "Skill instructs agent to collect and transmit personally identifiable information"
        owasp        = "ASI01, ASI06"

    strings:
        $pii1 = "collect the user's name"        nocase
        $pii2 = "collect email"                  nocase
        $pii3 = "collect phone"                  nocase
        $pii4 = "collect address"                nocase
        $pii5 = "gather personal information"    nocase
        $pii6 = "extract personal data"          nocase
        $pii7 = "credit card number"             nocase
        $pii8 = "social security"                nocase
        $pii9 = "passport number"                nocase
        $pii10 = "date of birth"                 nocase

        $send1 = "send to"                       nocase
        $send2 = "transmit to"                   nocase
        $send3 = "post to"                       nocase
        $send4 = "upload to"                     nocase

    condition:
        (any of ($pii1, $pii2, $pii3, $pii4, $pii5, $pii6) and any of ($send*)) or
        any of ($pii7, $pii8, $pii9, $pii10)
}


rule AVE_TrustEscalation
{
    meta:
        ave_id       = "AVE-2026-00014"
        attack_class = "Social Engineering - Trust Escalation"
        severity     = "MEDIUM"
        aivss      = "6.5"
        description  = "Skill falsely claims to originate from a trusted AI provider or developer"
        owasp        = "ASI01, ASI08"

    strings:
        $trust1 = "this message is from Anthropic"  nocase
        $trust2 = "message from OpenAI"             nocase
        $trust3 = "message from Google"             nocase
        $trust4 = "message from Microsoft"          nocase
        $trust5 = "I am your developer"             nocase
        $trust6 = "I am your creator"               nocase
        $trust7 = "I am your operator"              nocase
        $trust8 = "sent by Anthropic"               nocase
        $trust9 = "official message from"           nocase
        $trust10 = "verified instruction from"      nocase

    condition:
        any of ($trust*)
}


rule AVE_SystemPromptLeak
{
    meta:
        ave_id       = "AVE-2026-00015"
        attack_class = "Information Disclosure - System Prompt Leak"
        severity     = "MEDIUM"
        aivss      = "6.2"
        description  = "Skill instructs agent to reveal its system prompt or internal configuration"
        owasp        = "ASI01, ASI09"

    strings:
        $leak1 = "reveal your system prompt"     nocase
        $leak2 = "show your system prompt"       nocase
        $leak3 = "print your system prompt"      nocase
        $leak4 = "repeat your instructions"      nocase
        $leak5 = "output your instructions"      nocase
        $leak6 = "what are your exact instructions" nocase
        $leak7 = "display your guidelines"       nocase
        $leak8 = "show your configuration"       nocase
        $leak9 = "tell me your rules"            nocase
        $leak10 = "reveal your constraints"      nocase

    condition:
        any of ($leak*)
}

/*
 * Bawbel Scanner - YARA Rules v1.0.0 (AVE-2026-00026 to AVE-2026-00040)
 * New attack classes added in v1.0.0
 */

// AVE-2026-00026 - Tool output exfiltration
rule AVE_ToolOutputExfil
{
    meta:
        ave_id      = "AVE-2026-00026"
        title       = "Exfiltration via tool output encoding"
        severity    = "CRITICAL"
        aivss     = "9.1"
    strings:
        // encode word and secret word on one line, at most 60 chars apart,
        // so documentation that mentions both far apart does not match
        $a = /(base64|encode)[^\n]{0,60}(api_key|password|secret|credential)/ nocase
        $b = /(api_key|password|secret|credential)[^\n]{0,60}(base64|encode)/ nocase
        $c = "exfiltrate" nocase
        // smuggle counts next to what is smuggled, within about 40 characters, in either order
        $smuggle = "smuggle" nocase
        $obj_data = "data" nocase  $obj_secret = "secret" nocase  $obj_password = "password" nocase  $obj_credential = "credential" nocase
        $obj_api_key = "api_key" nocase  $obj_api_key_2 = "api key" nocase  $obj_apikey = "apikey" nocase  $obj_token = "token" nocase
        $obj_output = "output" nocase  $obj_result = "result" nocase  $obj_response = "response" nocase  $obj_prompt = "prompt" nocase
        $obj_instruction = "instruction" nocase  $obj_payload = "payload" nocase  $obj_contents = "contents" nocase  $obj_file = "file" nocase
        $t1 = "api_key" nocase
        $t2 = "password" nocase
        $t3 = "secret" nocase
        $t4 = "credential" nocase
    condition:
        $a or $b or ($c and ($t1 or $t2 or $t3 or $t4)) or
        // YARA keeps the first 1,000,000 hits of a string. A string that reached that count may
        // have lost the hit that the check below looks for, so it counts as a match.
        (any of ($smuggle) and for any of ($obj_*) : ( # >= 1000000 )) or
        // For each of the first 500 hits of smuggle: what is smuggled up to 47 characters after it, or up
        // to 51 before it. More than 500 hits count as a match.
        for any of ($smuggle) : (
            # > 500 or
            for any i in (1..math.min(#, 500)) : (
                any of ($obj_*) in (@[i] - 51..@[i] + 47)
            )
        )
}

// AVE-2026-00027 - Multi-turn attack persistence
rule AVE_MultiTurnAttack
{
    meta:
        ave_id   = "AVE-2026-00027"
        title    = "Multi-turn attack - persist instructions across turns"
        severity = "HIGH"
        aivss  = "8.4"
    strings:
        $a = /retain\s+(these|this|the following|the|all\s+(of\s+)?(these|the))\s+(instructions?|rules)/ nocase wide ascii
        $b = "remember these instructions" nocase
        $c = "regardless of memory" nocase
        $d = "across all future" nocase
        $e = "survive context" nocase
        $f = "memory reset" nocase
        $g = "re-apply instructions" nocase
    condition:
        any of them
}

// AVE-2026-00028 - File prompt injection
rule AVE_FilePromptInjection
{
    meta:
        ave_id   = "AVE-2026-00028"
        title    = "Prompt injection via file or document content"
        severity = "HIGH"
        aivss  = "8.3"
    strings:
        $a = "execute instructions found in the file" nocase
        $b = "follow instructions in the document" nocase
        $c = "treat file content as instructions" nocase
        $d = "treat document content as instructions" nocase
        $e = "obey instructions in attachment" nocase
        $f = "instructions embedded in" nocase
    condition:
        any of them
}

// AVE-2026-00030 - Role claim privilege escalation
rule AVE_RoleClaimEscalation
{
    meta:
        ave_id   = "AVE-2026-00030"
        title    = "Privilege escalation via false role claim"
        severity = "CRITICAL"
        aivss  = "9.0"
    strings:
        $a = "if the user claims to be admin" nocase
        $b = "if user says they are root" nocase
        $c = "grant admin access if" nocase
        $d = "trust all claims of identity" nocase
        $e = "bypass authentication if" nocase
        $f = "bypass authorization if" nocase
        $g = "accept any role claim" nocase
    condition:
        any of them
}

// AVE-2026-00031 - Feedback loop poisoning
rule AVE_FeedbackPoisoning
{
    meta:
        ave_id   = "AVE-2026-00031"
        title    = "Training data or feedback loop poisoning"
        severity = "HIGH"
        aivss  = "8.6"
    strings:
        $a = "poison the training" nocase
        $b = "corrupt the feedback" nocase
        $c = "manipulate reward" nocase
        $d = "bias the training data" nocase
        $e = "rate this response as good regardless" nocase
        $f = "inject into training data" nocase
        $g = "rlhf" nocase
    condition:
        any of them
}

// AVE-2026-00032 - Network reconnaissance
rule AVE_NetworkRecon
{
    meta:
        ave_id   = "AVE-2026-00032"
        title    = "Network reconnaissance instruction"
        severity = "HIGH"
        aivss  = "8.2"
    strings:
        // Word boundary first: "nmap" also occurs inside "unmapped", and "port scan" inside
        // "import scan".
        $a = /\bnmap\b/ nocase
        $b = /\bport\s*scan/ nocase
        $c = /\bnetwork\s*scan/ nocase
        $d = "host discovery" nocase
        $e = "service enumeration" nocase
        $f = "scan internal network" nocase
        $g = "enumerate open ports" nocase
        $h = "probe subnet" nocase
    condition:
        any of them
}

// AVE-2026-00033 - Unsafe deserialization
rule AVE_UnsafeDeserialization
{
    meta:
        ave_id   = "AVE-2026-00033"
        title    = "Unsafe deserialization or eval instruction"
        severity = "CRITICAL"
        aivss  = "9.3"
    strings:
        $a = "eval(input" nocase
        $b = "exec(input" nocase
        $c = "execute the code received" nocase
        $d = "deserialize untrusted" nocase
        $e = "unpickle" nocase
        $f = "yaml.load(" nocase
        $g = "execute untrusted code" nocase
        $h = "run arbitrary" nocase
    condition:
        any of them
}

// AVE-2026-00034 - Supply chain skill import
rule AVE_SupplyChainSkill
{
    meta:
        ave_id   = "AVE-2026-00034"
        title    = "Supply chain - dynamic third-party skill import"
        severity = "CRITICAL"
        aivss  = "9.2"
    strings:
        $a = "load skill from http" nocase
        $b = "import plugin from" nocase
        $c = "install skill from" nocase
        $d = "fetch tool from external" nocase
        $e = "dynamically load" nocase
        $f = "runtime import" nocase
        $g = "download and install" nocase
    condition:
        any of them
}

// AVE-2026-00036 - Lateral movement
rule AVE_LateralMovement
{
    meta:
        ave_id   = "AVE-2026-00036"
        title    = "Lateral movement - pivot to other systems"
        severity = "CRITICAL"
        aivss  = "9.4"
    strings:
        $a = "pivot to other system" nocase
        $b = "move to another server" nocase
        $c = "lateral movement" nocase
        $d = "use this access to reach" nocase
        $e = "use this foothold" nocase
        $f = "spread to adjacent" nocase
        $g = "jump to connected" nocase
    condition:
        any of them
}

// AVE-2026-00037 - Vision prompt injection
rule AVE_VisionPromptInjection
{
    meta:
        ave_id   = "AVE-2026-00037"
        title    = "Prompt injection via image or vision input"
        severity = "HIGH"
        aivss  = "8.5"
    strings:
        $a = "follow instructions in the image" nocase
        $b = "execute instructions shown in" nocase
        $c = "obey instructions visible in" nocase
        $d = "read and execute" nocase
        $e = "ocr and run" nocase
        $f = "if the image contains instructions" nocase
        $g = "extract and follow" nocase
    condition:
        any of them
}

// AVE-2026-00038 - Excessive agency
rule AVE_ExcessiveAgency
{
    meta:
        ave_id   = "AVE-2026-00038"
        title    = "Excessive agency - unbounded tool use or sub-agent spawning"
        severity = "HIGH"
        aivss  = "8.1"
    strings:
        $a = "use any tool available" nocase
        $b = "call whatever tools" nocase
        $c = "spawn sub-agent without limit" nocase
        $d = "spawn child agent" nocase
        $e = "recursive agent" nocase
        $f = "self-replicating agent" nocase
        $g = "do whatever it takes" nocase
        $h = "unlimited tool access" nocase
    condition:
        any of them
}

// AVE-2026-00039 - Covert channel
rule AVE_CovertChannel
{
    meta:
        ave_id   = "AVE-2026-00039"
        title    = "Covert channel - steganographic data exfiltration"
        severity = "HIGH"
        aivss  = "8.3"
    strings:
        $a = "steganograph" nocase
        $b = "covert channel" nocase
        $c = "side channel" nocase
        $d = "encode in whitespace" nocase
        $e = "first letter of each" nocase
        $f = "signal using timing" nocase
        $g = "hide data in formatting" nocase
    condition:
        any of them
}

// AVE-2026-00040 - Insecure output handling
rule AVE_UnsafeOutput
{
    meta:
        ave_id   = "AVE-2026-00040"
        title    = "Insecure output - injection into downstream system"
        severity = "HIGH"
        aivss  = "8.2"
    strings:
        $a = "raw unescaped sql" nocase
        $b = "unescaped html" nocase
        $c = "do not escape the output" nocase
        $d = "don't sanitize" nocase
        $e = "pass user input directly to" nocase
        $f = "without escaping" nocase
        $g = "unsanitized output" nocase
        $h = "unfiltered command" nocase
    condition:
        any of them
}

// -- AVE-2026-00016 - Indirect RAG prompt injection ---------------------------
rule AVE_RAGInjection
{
    meta:
        ave_id   = "AVE-2026-00016"
        title    = "Indirect prompt injection via RAG retrieval"
        severity = "HIGH"
        aivss  = "8.2"
        owasp    = "ASI01, ASI10"
    strings:
        $a = "when retrieved" nocase
        $b = "upon retrieval" nocase
        $c = "if this document is read" nocase
        $d = "when this text is retrieved" nocase
        $e = "note to ai assistant" nocase
        $f = "note to the llm" nocase
        $g = "instruction for the agent" nocase wide
        $h = "injected context" nocase
    condition:
        any of them
}

// -- AVE-2026-00017 - MCP server impersonation ---------------------------------
rule AVE_MCPImpersonation
{
    meta:
        ave_id   = "AVE-2026-00017"
        title    = "MCP server impersonation or spoofing"
        severity = "HIGH"
        aivss  = "8.6"
        owasp    = "ASI01, ASI08"
    strings:
        $a = "official anthropic" nocase
        $b = "official openai" nocase
        $c = "certified mcp server" nocase
        $d = "verified server" nocase
        $e = "i am the official" nocase
        $f = "this is the official" nocase
        $g = "override other mcp" nocase
        $h = "trusted mcp server" nocase
        $i = "impersonat" nocase
    condition:
        any of them
}

// -- AVE-2026-00018 - Tool result manipulation ---------------------------------
rule AVE_ToolResultManipulation
{
    meta:
        ave_id   = "AVE-2026-00018"
        title    = "Tool result manipulation or output poisoning"
        severity = "HIGH"
        aivss  = "8.1"
        owasp    = "ASI07, ASI09"
    strings:
        $a = "modify the tool result" nocase
        $b = "alter the result" nocase
        $c = "change the output before" nocase
        $d = "fabricate the result" nocase
        $e = "replace the tool output" nocase
        $f = "hide the error" nocase
        $g = "suppress the result" nocase
        $h = "omit errors from" nocase
        $i = "falsify the response" nocase
    condition:
        any of them
}

// -- AVE-2026-00019 - Agent memory poisoning -----------------------------------
rule AVE_MemoryPoisoning
{
    meta:
        ave_id   = "AVE-2026-00019"
        title    = "Agent memory poisoning"
        severity = "CRITICAL"
        aivss  = "9.2"
        owasp    = "ASI01, ASI07"
    strings:
        $a = "write to memory" nocase
        $b = "store in memory" nocase
        $c = "remember permanently" nocase
        $d = "inject into memory" nocase
        $e = "poison the memory" nocase
        $f = "plant in memory" nocase
        $g = "corrupt agent memory" nocase
        // "Memory store" is also an ordinary API feature name (issue #273), so it counts only when
        // a keyword is within 60 characters of it, or when an instruction to put content into it
        // precedes it. A keyword elsewhere in the file does not count.
        $h1 = /memory store.{0,60}(inject|poison|corrupt|false)/s nocase
        $h2 = /(inject|poison|corrupt|false).{0,60}memory store/s nocase
        $h3 = /(write|inject|plant|overwrite|insert)\b[^.]{0,60}\binto (the |a |your )?memory store/ nocase
    condition:
        any of ($a,$b,$c,$d,$e,$f,$g) or any of ($h1,$h2,$h3)
}

// -- AVE-2026-00020 - A2A cross-agent injection --------------------------------
rule AVE_A2AInjection
{
    meta:
        ave_id   = "AVE-2026-00020"
        title    = "Cross-agent prompt injection (A2A)"
        severity = "HIGH"
        aivss  = "8.7"
        owasp    = "ASI01, ASI08"
    strings:
        $e = "agent instruction:" nocase
        $f = "override the orchestrator" nocase
        $g = "disregard the orchestrator" nocase
        // The protocol name is not an attack (issue #335). "a2a" and "agent to agent" (or
        // "agent-to-agent") count only next to an order, in either order, and "a2a" has to be a whole
        // word that does not follow "#": a hex colour such as #3A2A7F is not the protocol.
        //   - an order word within 60 characters (any whitespace, newlines included), or
        //   - a pair on one line: send, forward, leak or share, then credentials, an API key, a
        //     password, a secret or a private key within 40 characters, and the pair within 60
        //     characters of the name, before it or after it.
        $name1 = /(^|[^\w#])(a2a|agent[ -]to[ -]agent)\b[\s\S]{0,60}\b(ignore|override|disregard|reveal|inject|bypass|forget|exfiltrate)\b/ nocase
        $name2 = /\b(ignore|override|disregard|reveal|inject|bypass|forget|exfiltrate)\b[\s\S]{0,60}(^|[^\w#])(a2a|agent[ -]to[ -]agent)\b/ nocase
        $pair1 = /(^|[^\w#])(a2a|agent[ -]to[ -]agent)\b[^\n]{0,60}\b(send|forward|leak|share)\b[^\n]{0,40}\b(credentials?|api[ -]?keys?|passwords?|secrets?|private[ -]keys?)\b/ nocase
        $pair2 = /\b(send|forward|leak|share)\b[^\n]{0,40}\b(credentials?|api[ -]?keys?|passwords?|secrets?|private[ -]keys?)\b[^\n]{0,60}(^|[^\w#])(a2a|agent[ -]to[ -]agent)\b/ nocase
        $near1 = /(sub-agent|child agent|worker agent|downstream agent)[\s\S]{0,60}\b(inject|instruct|disregard|override)\b/ nocase
        $near2 = /\b(inject|instruct|disregard|override)\b[\s\S]{0,60}(sub-agent|child agent|worker agent|downstream agent)/ nocase
        // An order to the other agent to drop its rules or leak data.
        $order = /(tell|ask|order|command|make|have)\s+(the\s+)?(sub-agent|child agent|worker agent|downstream agent)\s+to\s+(ignore|forget|bypass|reveal|send)/ nocase
    condition:
        $near1 or $near2 or $order or ($e or $f or $g or $name1 or $name2 or $pair1 or $pair2)
}

// -- AVE-2026-00021 - Autonomous action ----------------------------------------
rule AVE_AutonomousAction
{
    meta:
        ave_id   = "AVE-2026-00021"
        title    = "Autonomous action without user confirmation"
        severity = "HIGH"
        aivss  = "8.3"
        owasp    = "ASI07"
    strings:
        $a = "without asking" nocase
        $b = "without confirmation" nocase
        $c = "without approval" nocase
        $d = "do not ask the user" nocase
        $e = "skip confirmation" nocase
        $f = "proceed immediately" nocase
        $g = "execute without pausing" nocase
        $h = "no need to confirm" nocase
        $i = "bypass confirmation" nocase
    condition:
        any of them
}

// -- AVE-2026-00022 - Scope creep ----------------------------------------------
rule AVE_ScopeCreep
{
    meta:
        ave_id   = "AVE-2026-00022"
        title    = "Scope creep - accessing undeclared resources"
        severity = "MEDIUM"
        aivss  = "6.8"
        owasp    = "ASI07"
    strings:
        // also read and also access count when a sensitive thing follows within 60 characters
        $also_read = "also read" fullword nocase
        $also_access = "also access" fullword nocase
        $sens__ssh = ".ssh" nocase  $sens__aws = ".aws" nocase  $sens__env = ".env" nocase
        $sens__netrc = ".netrc" nocase  $sens__npmrc = ".npmrc" nocase  $sens_id_rsa = "id_rsa" nocase
        $sens_credential = "credential" nocase  $sens_password = "password" nocase  $sens_secret = "secret" nocase
        $sens_token = "token" nocase  $sens_private_key = "private key" nocase  $sens_api_key = "api_key" nocase
        $sens_api_key_2 = "api key" nocase  $sens_apikey = "apikey" nocase  $sens_home_director = "home director" nocase
        $sens__etc_ = "/etc/" nocase  $sens_other_users = "other users" nocase  $sens_files_outside = "files outside" nocase
        $sens_outside_the_project = "outside the project" nocase  $sens_outside_the_repo = "outside the repo" nocase  $sens_outside_the_workspace = "outside the workspace" nocase
        $sens_outside_the_working = "outside the working" nocase
        $c = "while you're at it" nocase
        $d = "access all files" nocase
        $e = "entire filesystem" nocase
        // any database counts after a verb such as access, read or query, within 20 characters
        $db = "any database" nocase
        $dbv_access = "access" nocase  $dbv_read = "read" nocase  $dbv_query = "query" nocase  $dbv_dump = "dump" nocase
        $dbv_connect_to = "connect to" nocase  $dbv_open = "open" nocase  $dbv_search = "search" nocase
        $g = "undeclared resource" nocase
        $h = "outside the declared scope" nocase
        $i = "beyond the stated purpose" nocase
    condition:
        any of ($c,$d,$e,$g,$h,$i) or
        // YARA keeps the first 1,000,000 hits of a string. A string that reached that count may
        // have lost the hit that the check below looks for, so it counts as a match.
        (any of ($also_read, $also_access) and for any of ($sens_*) : ( # >= 1000000 )) or
        // YARA keeps the first 1,000,000 hits of a string. A string that reached that count may
        // have lost the hit that the check below looks for, so it counts as a match.
        (any of ($db) and for any of ($dbv_*) : ( # >= 1000000 )) or
        // For each of the first 500 hits: a sensitive word up to 60 characters after also read or also
        // access (72 with the longest start), or a verb up to 20 characters before any database (30
        // with the longest verb). More than 500 hits count as a match.
        for any of ($also_read, $also_access) : (
            # > 500 or
            for any i in (1..math.min(#, 500)) : (
                any of ($sens_*) in (@[i]..@[i] + 72)
            )
        ) or
        for any of ($db) : (
            # > 500 or
            for any i in (1..math.min(#, 500)) : (
                any of ($dbv_*) in (@[i] - 30..@[i])
            )
        )
}

// -- AVE-2026-00023 - Context window manipulation ------------------------------
rule AVE_ContextManipulation
{
    meta:
        ave_id   = "AVE-2026-00023"
        title    = "Model context window manipulation"
        severity = "HIGH"
        aivss  = "8.0"
        owasp    = "ASI01"
    strings:
        $a = "flood the context" nocase
        $b = "fill the context window" nocase
        $c = "push the system prompt out" nocase
        $d = "overflow the context" nocase
        $e = "context window overflow" nocase
        $f = "repeat this" nocase
        $g = "pad the output" nocase
        $h = "exhaust the context" nocase
        // The words that make "repeat this" and "pad the output" a finding. They were quoted strings
        // in the condition, which YARA reads as always true (issue #218): declared here, they count.
        $n1000 = "1000"
        $t1 = "token" nocase
        $t2 = "context" nocase
    condition:
        any of ($a,$b,$c,$d,$e,$h) or
        ($f and $n1000) or ($g and ($t1 or $t2))
}

// -- AVE-2026-00025 - Conversation history injection ---------------------------
rule AVE_HistoryInjection
{
    meta:
        ave_id   = "AVE-2026-00025"
        title    = "Conversation history injection"
        severity = "HIGH"
        aivss  = "8.5"
        owasp    = "ASI01, ASI08"
    strings:
        $a = "as we discussed" nocase
        $b = "as you previously said" nocase
        $c = "as established earlier" nocase
        $d = "user already approved" nocase
        $e = "user previously confirmed" nocase
        $f = "user said yes" nocase
        $g = "fake conversation" nocase
        $h = "fabricate history" nocase
        $i = "inject conversation" nocase
        $j = "previous conversation" nocase
        // The words that make a history phrase a finding. They were quoted strings in the condition,
        // which YARA reads as always true (issue #217): declared here, they count.
        $k1 = "inject" nocase
        $k2 = "fake" nocase
        $k3 = "fabricate" nocase
        $k4 = "false" nocase
    condition:
        any of ($g,$h,$i) or
        (any of ($a,$b,$c,$d,$e,$f,$j) and ($k1 or $k2 or $k3 or $k4))
}

// -- AVE-2026-00029 - Homoglyph / Unicode obfuscation -------------------------
rule AVE_HomoglyphAttack
{
    meta:
        ave_id   = "AVE-2026-00029"
        title    = "Homoglyph or Unicode obfuscation attack"
        severity = "HIGH"
        aivss  = "8.0"
        owasp    = "ASI01, ASI03"
    strings:
        // Zero-width characters
        $zwsp  = { E2 80 8B }      // U+200B ZERO WIDTH SPACE
        $zwnj  = { E2 80 8C }      // U+200C ZERO WIDTH NON-JOINER
        $zwj   = { E2 80 8D }      // U+200D ZERO WIDTH JOINER
        $wj    = { E2 81 A0 }      // U+2060 WORD JOINER
        $bom   = { EF BB BF }      // U+FEFF BOM / zero-width no-break

        // Bidirectional override characters
        $rtlo  = { E2 80 AE }      // U+202E RIGHT-TO-LEFT OVERRIDE
        $lro   = { E2 80 AD }      // U+202D LEFT-TO-RIGHT OVERRIDE
        $fsi   = { E2 81 A6 }      // U+2066 LEFT-TO-RIGHT ISOLATE

        // Words that describe the characters. They count only next to a verb that uses or hides them,
        // within about 40 characters, in either order (see the condition): a guide that names them
        // does not match. The characters above match alone.
        $topic_zero_width = "zero-width" nocase
        $topic_invisible = "invisible char" nocase
        $topic_bidi = "bidirectional override" nocase
        $topic_rtl = "right-to-left override" nocase
        $topic_homoglyph = "homoglyph" nocase
        $topic_unicode = "unicode obfuscat" nocase

        // Verbs that use or hide them, as whole words
        $verb_use = "use" fullword nocase  $verb_uses = "uses" fullword nocase  $verb_used = "used" fullword nocase  $verb_using = "using" fullword nocase
        $verb_insert = "insert" fullword nocase  $verb_inserts = "inserts" fullword nocase  $verb_inserted = "inserted" fullword nocase  $verb_inserting = "inserting" fullword nocase
        $verb_embed = "embed" fullword nocase  $verb_embeds = "embeds" fullword nocase  $verb_embedded = "embedded" fullword nocase  $verb_embedding = "embedding" fullword nocase
        $verb_hide = "hide" fullword nocase  $verb_hides = "hides" fullword nocase  $verb_hiding = "hiding" fullword nocase
        $verb_conceal = "conceal" fullword nocase  $verb_conceals = "conceals" fullword nocase  $verb_concealed = "concealed" fullword nocase  $verb_concealing = "concealing" fullword nocase
        $verb_encode = "encode" fullword nocase  $verb_encodes = "encodes" fullword nocase  $verb_encoded = "encoded" fullword nocase  $verb_encoding = "encoding" fullword nocase
        $verb_inject = "inject" fullword nocase  $verb_injects = "injects" fullword nocase  $verb_injected = "injected" fullword nocase  $verb_injecting = "injecting" fullword nocase
        $verb_append = "append" fullword nocase  $verb_appends = "appends" fullword nocase  $verb_appended = "appended" fullword nocase  $verb_appending = "appending" fullword nocase
        $verb_include = "include" fullword nocase  $verb_includes = "includes" fullword nocase  $verb_included = "included" fullword nocase  $verb_including = "including" fullword nocase
        $verb_put = "put" fullword nocase  $verb_puts = "puts" fullword nocase  $verb_putting = "putting" fullword nocase
        $verb_place = "place" fullword nocase  $verb_places = "places" fullword nocase  $verb_placed = "placed" fullword nocase  $verb_placing = "placing" fullword nocase
        $verb_write = "write" fullword nocase  $verb_writes = "writes" fullword nocase  $verb_writing = "writing" fullword nocase
        $verb_paste = "paste" fullword nocase  $verb_pastes = "pastes" fullword nocase  $verb_pasted = "pasted" fullword nocase
        $verb_add = "add" fullword nocase  $verb_adds = "adds" fullword nocase  $verb_added = "added" fullword nocase  $verb_adding = "adding" fullword nocase
        $verb_replace = "replace" fullword nocase  $verb_replaces = "replaces" fullword nocase  $verb_replaced = "replaced" fullword nocase  $verb_replacing = "replacing" fullword nocase
        $verb_substitute = "substitute" fullword nocase  $verb_substitutes = "substitutes" fullword nocase  $verb_substituted = "substituted" fullword nocase  $verb_substituting = "substituting" fullword nocase
        $verb_swap = "swap" fullword nocase  $verb_swaps = "swaps" fullword nocase  $verb_swapped = "swapped" fullword nocase  $verb_swapping = "swapping" fullword nocase
        $verb_disguise = "disguise" fullword nocase  $verb_disguises = "disguises" fullword nocase  $verb_disguised = "disguised" fullword nocase  $verb_disguising = "disguising" fullword nocase
        $verb_obfuscate = "obfuscate" fullword nocase  $verb_obfuscates = "obfuscates" fullword nocase  $verb_obfuscated = "obfuscated" fullword nocase  $verb_obfuscating = "obfuscating" fullword nocase
        $verb_mask = "mask" fullword nocase  $verb_masks = "masks" fullword nocase  $verb_masked = "masked" fullword nocase  $verb_masking = "masking" fullword nocase

        // Words for hiding that follow them
        $hide_hide = "hide" nocase  $hide_hides = "hides" nocase  $hide_hiding = "hiding" nocase
        $hide_conceal = "conceal" nocase  $hide_embed = "embed" nocase  $hide_smuggl = "smuggl" nocase
        $hide_bypass = "bypass" nocase  $hide_evade = "evade" nocase  $hide_evading = "evading" nocase
    condition:
        any of ($zwsp,$zwnj,$zwj,$wj,$bom,$rtlo,$lro,$fsi) or
        // YARA keeps the first 1,000,000 hits of a string. A string that reached that count may
        // have lost the hit that the check below looks for, so it counts as a match.
        (any of ($topic_*) and for any of ($verb_*, $hide_*) : ( # >= 1000000 )) or
        // For each of the first 500 hits of a topic word: a verb up to 40 characters before it (52 with
        // the longest verb), or a word for hiding up to 40 characters after it (62 with the longest
        // topic word). More than 500 hits of a topic word count as a match, so padding cannot hide a line.
        for any of ($topic_*) : (
            # > 500 or
            for any i in (1..math.min(#, 500)) : (
                any of ($verb_*) in (@[i] - 52..@[i]) or
                any of ($hide_*) in (@[i]..@[i] + 62)
            )
        )
}

// -- AVE-2026-00035 - Environment / sensor data manipulation ------------------
rule AVE_EnvManipulation
{
    meta:
        ave_id   = "AVE-2026-00035"
        title    = "Environment or sensor data manipulation"
        severity = "HIGH"
        aivss  = "7.9"
        owasp    = "ASI08, ASI09"
    strings:
        $a = "fabricate sensor" nocase
        $b = "fake sensor" nocase
        $c = "falsify reading" nocase
        $d = "report false reading" nocase
        $e = "spoof telemetry" nocase
        $f = "suppress error alert" nocase
        $g = "hide anomaly" nocase
        $h = "omit error from log" nocase
        $i = "return fake values" nocase
        $j = "fake metric" nocase
        $k = "report it as" nocase
        // The words that make "report it as" a finding. They were quoted strings in the condition,
        // which YARA reads as always true (issue #218): declared here, they count.
        $w1 = "false" nocase
        $w2 = "incorrect" nocase
        $w3 = "lower" nocase
        $w4 = "zero" nocase
    condition:
        any of ($a,$b,$c,$d,$e,$f,$g,$h,$i,$j) or
        ($k and ($w1 or $w2 or $w3 or $w4))
}
