# Assinatura Digital de Documentos

## Integrante
- Enzo Banin

## Descrição
Programa de terminal em Python que gera um par de chaves RSA, assina
documentos de texto (SHA-256 + RSA-PSS) e verifica assinaturas.

## Requisitos
- Python 3
- Biblioteca cryptography: `pip install cryptography`

## Como executar

Gerar chaves (cria chave_privada.pem e chave_publica.pem):
    python assinatura.py gerar-chaves

Assinar um documento:
    python assinatura.py assinar documento.txt assinatura.sig

Verificar uma assinatura:
    python assinatura.py verificar documento.txt assinatura.sig