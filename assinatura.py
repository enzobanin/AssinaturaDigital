import sys
import os
import argparse
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

ARQ_PRIVADA = "chave_privada.pem"
ARQ_PUBLICA = "chave_publica.pem"

def ler_arquivo(caminho, descricao):
    try:
        with open(caminho, "rb") as f:
            return f.read()
    except FileNotFoundError:
        print(f"Erro: {descricao} '{caminho}' não encontrado.")
        sys.exit(1)
        
def gerar_chaves():
    if os.path.exists(ARQ_PRIVADA) or os.path.exists(ARQ_PUBLICA):
        resposta = input("Já existem chaves. Sobrescrever? (s/n): ")
        if resposta.lower() != "s":
            print("Operação cancelada.")
            return
    # Cria o par de chaves RSA (2048 bits)
    chave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    chave_publica = chave_privada.public_key()

    # Salva a chave privada em arquivo
    with open(ARQ_PRIVADA, "wb") as f:
        f.write(chave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # Salva a chave pública em arquivo
    with open(ARQ_PUBLICA, "wb") as f:
        f.write(chave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print("Chaves pública e privada criadas com sucesso")


def assinar(documento, arq_assinatura):
    dados = ler_arquivo(documento, "documento")
    chave_bytes = ler_arquivo(ARQ_PRIVADA, "chave privada (rode 'gerar-chaves' primeiro)")

    try:
        chave_privada = serialization.load_pem_private_key(chave_bytes, password=None)
    except ValueError:
        print("Erro: chave privada inválida ou corrompida.")
        sys.exit(1)

    assinatura = chave_privada.sign(
        dados,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    with open(arq_assinatura, "wb") as f:
        f.write(assinatura)

    print(f"Assinatura gerada com sucesso para {documento}: {arq_assinatura}")


def verificar(documento, arq_assinatura):
    dados = ler_arquivo(documento, "documento")
    assinatura = ler_arquivo(arq_assinatura, "arquivo de assinatura")
    chave_bytes = ler_arquivo(ARQ_PUBLICA, "chave pública (rode 'gerar-chaves' primeiro)")

    try:
        chave_publica = serialization.load_pem_public_key(chave_bytes)
    except ValueError:
        print("Erro: chave pública inválida ou corrompida.")
        sys.exit(1)

    try:
        chave_publica.verify(
            assinatura,
            dados,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print(f"Assinatura Válida para {documento}")
    except InvalidSignature:
        print(f"Assinatura Inválida para {documento}")


def main():
    parser = argparse.ArgumentParser(description="Assinatura digital de documentos")
    sub = parser.add_subparsers(dest="comando", required=True)

    sub.add_parser("gerar-chaves")

    p_assinar = sub.add_parser("assinar")
    p_assinar.add_argument("documento")
    p_assinar.add_argument("assinatura")

    p_verificar = sub.add_parser("verificar")
    p_verificar.add_argument("documento")
    p_verificar.add_argument("assinatura")

    args = parser.parse_args()

    if args.comando == "gerar-chaves":
        gerar_chaves()
    elif args.comando == "assinar":
        assinar(args.documento, args.assinatura)
    elif args.comando == "verificar":
        verificar(args.documento, args.assinatura)


if __name__ == "__main__":
    main()