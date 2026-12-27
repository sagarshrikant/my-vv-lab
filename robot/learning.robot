*** Settings ***
Library    SwitchLib.py

*** Test Cases ***
Unknown Destination Is Flooded
    [Tags]    REQ-L2-002
    Create Switch With Ports In Vlan    10    p1    p2    p3
    Send Frame    p1    dst=B    src=A
    Frame Should Leave Through    p2    p3

Known Destination Goes To One Port Only
    [Tags]    REQ-L2-001
    Create Switch With Ports In Vlan    10    p1    p2    p3
    Send Frame    p2    dst=A    src=B
    Send Frame    p1    dst=B    src=A
    Frame Should Leave Through    p2