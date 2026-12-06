import argparse
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

ARQ_PRIVADA = "chave_privada.pem"
ARQ_PUBLICA = "chave_publica.pem"


def gerar_chaves():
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
    # 1. Lê o documento (em bytes)
    with open(documento, "rb") as f:
        dados = f.read()

    # 2. Carrega a chave privada
    with open(ARQ_PRIVADA, "rb") as f:
        chave_privada = serialization.load_pem_private_key(f.read(), password=None)

    # 3. Calcula o hash (SHA-256) e assina com a chave privada
    assinatura = chave_privada.sign(
        dados,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    # 4. Salva a assinatura em arquivo
    with open(arq_assinatura, "wb") as f:
        f.write(assinatura)

    print(f"Assinatura gerada com sucesso para {documento}: {arq_assinatura}")


def verificar(documento, arq_assinatura):
    # 1. Lê o documento recebido e a assinatura
    with open(documento, "rb") as f:
        dados = f.read()
    with open(arq_assinatura, "rb") as f:
        assinatura = f.read()

    # 2. Carrega a chave pública
    with open(ARQ_PUBLICA, "rb") as f:
        chave_publica = serialization.load_pem_public_key(f.read())

    # 3. Verifica: a biblioteca calcula o hash do documento, abre a assinatura
    #    com a chave pública e compara os dois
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