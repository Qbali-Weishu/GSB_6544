rule Test_Malware_Signature
{
    meta:
        description = "测试用恶意软件特征规则"
        author = "MalScanner Test"
        date = "2026-04-27"
        severity = "high"
    
    strings:
        $test_marker = "MALWARE_TEST_SIGNATURE_2026"
    
    condition:
        $test_marker
}

rule Suspicious_Pattern
{
    meta:
        description = "可疑模式检测规则"
        author = "MalScanner Test"
        severity = "medium"
    
    strings:
        $sus1 = "suspicious_content_here"
        $sus2 = "eval(" fullword
    
    condition:
        any of them
}