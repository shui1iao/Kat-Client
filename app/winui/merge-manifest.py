#!/usr/bin/env python3
"""Merge the SDK's WinRT registrations into our app-only manifest on Linux."""
import sys
from xml.dom import minidom

_, _, _, sdk, app, dest = sys.argv
manifest = minidom.parse(app)
root = manifest.documentElement
registrations = minidom.parse(sdk)
for prefix in ('asmv3', 'winrtv1'):
    key = 'xmlns:' + prefix
    root.setAttribute(key, registrations.documentElement.getAttribute(key))
files = registrations.getElementsByTagName('asmv3:file')
if not files:
    raise ValueError('No WinRT classes in the SDK manifest')
# WinUI ships a common fragment even when its optional browser package isn't
# present. Omit only that server and the two corresponding control registrations.
for entry in files:
    if entry.getAttribute('name').casefold() == 'microsoft.web.webview2.core.dll':
        continue
    for cls in entry.getElementsByTagName('winrtv1:activatableClass'):
        if cls.getAttribute('name') in ('Microsoft.UI.Xaml.Controls.WebView2',
                                        'Microsoft.UI.Xaml.Automation.Peers.WebView2AutomationPeer'):
            entry.removeChild(cls)
    root.appendChild(manifest.importNode(entry, True))
with open(dest.removeprefix('-out:'), 'wb') as output:
    output.write(manifest.toxml(encoding='utf-8'))
