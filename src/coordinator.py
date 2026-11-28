"""Federation Coordinator: regista e revoga membros, gere épocas e pseudónimos.

O que tem de garantir:
- publica a lista ASSINADA dos membros ativos (faz de CA): quem publica cifra a
  chave de cada relatório para cada membro dessa lista. O Coordinator não tem
  nenhuma chave dos relatórios, por isso não os consegue ler;
- um membro revogado sai da lista e não recebe pseudónimos novos (revogação);
- cada membro só recebe UM pseudónimo assinado por época (corroborações únicas);
- não sabe que pseudónimo é de quem (assinatura cega -> anonimato).
"""

from src import crypto_utils as cu
from src.envelope import roster_bytes


class Coordinator:
    def __init__(self, tsa):
        # a TSA serve para marcar o INÍCIO de cada época (ver new_epoch)
        self.tsa = tsa
        # epoch -> n.º de série da TSA no momento em que essa época começou
        self.epoch_start_serial = {}

        # member_id -> {"rsa_pk": ..., "sign_pk": ..., "active": True/False}
        self.members = {}

        self.epoch = 0

        # epoch -> par RSA para a assinatura cega dos pseudónimos DESSA época.
        # Uma chave diferente por época: um certificado de uma época não serve
        # para outra (o Coordinator não vê a época escrita dentro do envelope cego).
        self.blind_keys = {0: cu.new_rsa_keypair()}

        # (member_id, epoch) já pediu pseudónimo?  -> impede pedir dois
        self.pseudonyms_issued = set()

        # par Ed25519 para assinar a LISTA dos membros (o Coordinator faz de CA):
        # assim ninguém no meio consegue trocar as chaves públicas da lista
        self.ca_sk, self.ca_pk = cu.new_signing_keypair()
        # sobe sempre que a lista muda (entrada ou revogação): uma lista
        # antiga reenviada por um atacante tem uma versão mais baixa
        self.roster_version = 0

    def blind_pk(self, epoch: int):
        """Chave pública da assinatura cega de uma época (para os membros verificarem)."""
        return self.blind_keys[epoch][1]

    # ------------------------------------------------------------ membros
    def register_member(self, member_id: str, rsa_pk, sign_pk) -> None:
        """Adiciona um membro novo.

        rsa_pk  -> chave pública RSA do membro (vai para a lista: quem publica
                   cifra para ela a chave de cada relatório)
        sign_pk -> chave pública Ed25519 de longo prazo (identidade do membro)
        """
        if member_id in self.members:
            raise ValueError(f"o membro {member_id} já está registado")
        self.members[member_id] = {
            "rsa_pk": rsa_pk,
            "sign_pk": sign_pk,
            "active": True,
        }
        self.roster_version += 1

    def revoke_member(self, member_id: str) -> None:
        """Revoga um membro: tira-o da lista e muda de época.

        Fora da lista, deixa de receber cópias da chave dos relatórios novos.
        Na época nova não recebe pseudónimo, e a TSA marca o fim da antiga.
        """
        if not self.is_active(member_id):
            raise ValueError(f"o membro {member_id} não existe ou já está revogado")
        self.members[member_id]["active"] = False
        self.roster_version += 1
        self.new_epoch()  # pseudónimos novos, que o revogado nunca vai receber

    def is_active(self, member_id: str) -> bool:
        """True se o membro existe e não foi revogado."""
        return member_id in self.members and self.members[member_id]["active"]

    def get_roster(self) -> dict:
        """Lista ASSINADA dos membros ativos e das suas chaves públicas RSA.

        Quem publica cifra a chave de cada relatório para cada membro desta lista.
        O Coordinator não está na lista: não recebe cópia, não consegue ler.
        """
        roster = {
            "version": self.roster_version,
            "epoch": self.epoch,
            "members": {member_id: cu.rsa_public_key_bytes(dados["rsa_pk"])
                        for member_id, dados in self.members.items() if dados["active"]},
        }
        roster["signature"] = cu.sign(self.ca_sk, roster_bytes(roster))
        return roster

    def get_sign_pk(self, member_id: str):
        """Chave pública de IDENTIDADE de um membro (o Arbiter usa-a nas disputas)."""
        # também para revogados: um revogado continua responsável pelo que publicou
        return self.members[member_id]["sign_pk"]

    # ------------------------------------------------------------- épocas
    def new_epoch(self) -> int:
        """Incrementa a época e gera um par RSA (assinatura cega) novo."""
        self.epoch += 1
        self.blind_keys[self.epoch] = cu.new_rsa_keypair()     # par RSA cego novo

        # pedir um carimbo à TSA: o n.º de série marca o fim da época anterior.
        # Um envelope da época anterior carimbado DEPOIS disto é de um revogado
        # (ou de alguém que tenta enganar) e é rejeitado pelos membros.
        token = self.tsa.timestamp(cu.sha256(f"início da época {self.epoch}".encode()))
        self.epoch_start_serial[self.epoch] = token["serial"]
        return self.epoch

    def epoch_end_serial(self, epoch: int):
        """N.º de série da TSA a partir do qual a época `epoch` já acabou (None se é a atual)."""
        return self.epoch_start_serial.get(epoch + 1)

    # --------------------------------------------------------- pseudónimos
    def sign_pseudonym(self, member_id: str, epoch: int, blinded: int) -> int:
        """Assina (às cegas) a chave pública do pseudónimo de um membro.

        O Coordinator sabe QUEM pede, mas não vê O QUE assina (está cegado),
        por isso não consegue ligar o pseudónimo ao membro.

        - recusar se o membro estiver revogado
        - recusar se (member_id, epoch) já estiver em self.pseudonyms_issued
        - só assinar para a época ATUAL, com a chave dessa época
        """
        # 1. um revogado (ou alguém que nunca entrou) não recebe pseudónimo
        if not self.is_active(member_id):
            raise PermissionError(f"{member_id} não existe ou está revogado")
        # 2. só a época atual: assim ninguém junta pseudónimos de épocas antigas
        if epoch != self.epoch:
            raise PermissionError(f"só se assinam pseudónimos da época atual ({self.epoch})")
        # 3. um por membro por época (senão podia corroborar várias vezes)
        if (member_id, epoch) in self.pseudonyms_issued:
            raise PermissionError(f"{member_id} já tem pseudónimo na época {epoch}")
        self.pseudonyms_issued.add((member_id, epoch))

        # 4. assinar com a chave RSA DESTA época, sem ver o que está a assinar
        return cu.blind_sign(self.blind_keys[epoch][0], blinded)
