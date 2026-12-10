#!/usr/bin/env python3
"""Prove shared transfer validation gates detect removed security checks.

Go overlays keep deliberate mutations out of the working tree. These are
synthetic validation gates, not production authentication tests.
"""
import json, pathlib, subprocess, tempfile
root=pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='transfer-mutations-') as directory:
    temp=pathlib.Path(directory)
    source=root/'pkg/filetransfers/protocol.go'
    text=source.read_text()
    begin=text.index('func ValidateDigest(')
    opening=text.index('{',begin)
    depth=1; end=opening+1
    while depth:
        depth += (text[end]=='{') - (text[end]=='}'); end+=1
    mutated=text[:opening+1]+'\n return nil\n'+text[end-1:]
    replacement=temp/'protocol.go';replacement.write_text(mutated)
    overlay=temp/'overlay.json';overlay.write_text(json.dumps({'Replace':{str(source):str(replacement)}}))
    result=subprocess.run(['go','test','-overlay='+str(overlay),'-run','TestDigestConformance','.'],cwd=root/'pkg/filetransfers',text=True,capture_output=True)
    if result.returncode==0: raise SystemExit('FAIL: digest-validation mutation escaped detection')
    if '--- FAIL: TestDigestConformance' not in result.stdout: raise SystemExit(result.stdout+result.stderr)
    print('PASS: removing digest validation makes shared rejection fixtures fail')
    source=root/'pkg/filetransfers/store.go';text=source.read_text()
    needle='if r.AgentID != a.AgentID || r.Session != a.Session {'
    assert text.count(needle)==1
    replacement=temp/'store.go';replacement.write_text(text.replace(needle,'if false {'))
    overlay.write_text(json.dumps({'Replace':{str(source):str(replacement)}}))
    result=subprocess.run(['go','test','-overlay='+str(overlay),'-run','TestHTTPRoundtripAndBoundaryDenials','.'],cwd=root/'pkg/filetransfers',text=True,capture_output=True)
    if result.returncode==0: raise SystemExit('FAIL: ownership mutation escaped detection')
    if 'foreign status=404' in result.stdout or 'foreign status=200' not in result.stdout: raise SystemExit(result.stdout+result.stderr)
    print('PASS: removing session ownership makes the cross-session denial check fail')
