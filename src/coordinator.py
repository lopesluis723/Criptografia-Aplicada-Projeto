"""Federation Coordinator: regista e revoga membros, gere épocas e chaves de grupo.

O que tem de garantir:
- só membros ativos recebem a chave de grupo da época (confidencialidade);
- um membro revogado deixa de receber chaves novas (revogação);
- cada membro só recebe UM pseudónimo assinado por época (corroborações únicas);
- não sabe que pseudónimo é de quem (assinatura cega -> anonimato).
"""

from src import crypto_utils as cu


class Coordinator:
    def __init__(self):
        # member_id -> {"rsa_pk": ..., "sign_pk": ..., "active": True/False}
        self.members = {}

        self.epoch = 0
        # epoch -> chave AES-256 dessa época
        self.epoch_keys = {0: cu.new_aes_key()}

        # epoch -> par RSA para a assinatura cega dos pseudónimos DESSA época.
        # Uma chave diferente por época: um certificado de uma época não serve
        # para outra (o Coordinator não vê a época escrita dentro do envelope cego).
        self.blind_keys = {0: cu.new_rsa_keypair()}

    def blind_pk(self, epoch: int):
        """Chave pública da assinatura cega de uma época (para os membros verificarem)."""
        return self.blind_keys[epoch][1]

        # (member_id, epoch) já pediu pseudónimo?  -> impede pedir dois
        self.pseudonyms_issued = set()

    # ------------------------------------------------------------ membros
    def register_member(self, member_id: str, rsa_pk, sign_pk) -> None:
        """Adiciona um membro novo.

        rsa_pk  -> chave pública RSA do membro, para lhe enviar a chave de grupo
        sign_pk -> chave pública Ed25519 de longo prazo (identidade do membro)
        """
        # TODO: guardar em self.members com "active": True
        raise NotImplementedError

    def revoke_member(self, member_id: str) -> None:
        """Revoga um membro: marca-o como inativo e muda de época.

        Ao mudar de época gera-se uma chave nova que o revogado nunca vai receber.
        """
        # TODO: active = False ; self.new_epoch()
        raise NotImplementedError

    def is_active(self, member_id: str) -> bool:
        raise NotImplementedError

    def get_sign_pk(self, member_id: str):
        """Chave pública de IDENTIDADE de um membro (o Arbiter usa-a nas disputas)."""
        raise NotImplementedError

    # ------------------------------------------------------------- épocas
    def new_epoch(self) -> int:
        """Incrementa a época e gera uma chave AES nova e um par RSA (assinatura cega) novo."""
        # TODO: self.epoch += 1 ; self.epoch_keys[self.epoch] = cu.new_aes_key()
        #       self.blind_keys[self.epoch] = cu.new_rsa_keypair()
        raise NotImplementedError

    def get_epoch_key(self, member_id: str, epoch: int) -> bytes:
        """Devolve a chave da época CIFRADA com a chave RSA do membro.

        - recusar se o membro não existir ou estiver revogado
        - membros que estiveram offline podem pedir épocas antigas
          (mas só épocas em que ainda eram ativos)
        """
        # TODO: verificar is_active ; return cu.rsa_encrypt(rsa_pk, self.epoch_keys[epoch])
        raise NotImplementedError

    # --------------------------------------------------------- pseudónimos
    def sign_pseudonym(self, member_id: str, epoch: int, blinded: int) -> int:
        """Assina (às cegas) a chave pública do pseudónimo de um membro.

        O Coordinator sabe QUEM pede, mas não vê O QUE assina (está cegado),
        por isso não consegue ligar o pseudónimo ao membro.

        - recusar se o membro estiver revogado
        - recusar se (member_id, epoch) já estiver em self.pseudonyms_issued
        - só assinar para a época ATUAL, com a chave dessa época
        """
        # TODO: verificações ; registar ;
        #       return cu.blind_sign(self.blind_keys[epoch][0], blinded)
        raise NotImplementedError
