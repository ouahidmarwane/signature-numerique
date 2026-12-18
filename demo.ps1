# Démonstration complète : clés -> signature -> vérification -> falsification
Set-Content -Path demo_document.txt -Value "Contrat : Alice paie 100 euros a Bob."
python main.py keygen --dossier cles_demo --sans-mdp
python main.py sign demo_document.txt --cle cles_demo/cle_privee.pem --nom "Alice"
Write-Host "`n--- Verification du document original ---"
python main.py verify demo_document.txt --cle cles_demo/cle_publique.pem
Write-Host "`n--- On modifie le document (100 -> 900) ---"
Set-Content -Path demo_document.txt -Value "Contrat : Alice paie 900 euros a Bob."
python main.py verify demo_document.txt --cle cles_demo/cle_publique.pem
Write-Host "`n--- RSA manuel ---"
python -m signature_tool.rsa_manuel
