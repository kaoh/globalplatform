/* Compare the public structures used by existing SCP clients with release 3.0.0. */
#include <stddef.h>
#include <stdio.h>
#include <globalplatform/globalplatform.h>

#define FIELD(type, field) printf(#type "." #field " %zu %zu\n", \
    offsetof(type, field), sizeof(((type *)0)->field))

int main(void) {
    printf("GP211_SECURITY_INFO %zu\n", sizeof(GP211_SECURITY_INFO));
    FIELD(GP211_SECURITY_INFO, securityLevel);
    FIELD(GP211_SECURITY_INFO, secureChannelProtocol);
    FIELD(GP211_SECURITY_INFO, secureChannelProtocolImpl);
    FIELD(GP211_SECURITY_INFO, C_MACSessionKey);
    FIELD(GP211_SECURITY_INFO, R_MACSessionKey);
    FIELD(GP211_SECURITY_INFO, encryptionSessionKey);
    FIELD(GP211_SECURITY_INFO, dataEncryptionSessionKey);
    FIELD(GP211_SECURITY_INFO, lastC_MAC);
    FIELD(GP211_SECURITY_INFO, lastR_MAC);
    FIELD(GP211_SECURITY_INFO, keySetVersion);
    FIELD(GP211_SECURITY_INFO, keyIndex);
    FIELD(GP211_SECURITY_INFO, invokingAid);
    FIELD(GP211_SECURITY_INFO, invokingAidLength);
    FIELD(GP211_SECURITY_INFO, sessionEncryptionCounter);
    FIELD(GP211_SECURITY_INFO, keyLength);

    printf("GP211_SCP_INFORMATION %zu\n", sizeof(GP211_SCP_INFORMATION));
    FIELD(GP211_SCP_INFORMATION, scpIdentifier);
    FIELD(GP211_SCP_INFORMATION, scpOptions);
    FIELD(GP211_SCP_INFORMATION, scpOptionsLength);
    FIELD(GP211_SCP_INFORMATION, scpOptionsMask);
    FIELD(GP211_SCP_INFORMATION, scpOptionsMaskLength);
    FIELD(GP211_SCP_INFORMATION, supportedKeySizes);
    FIELD(GP211_SCP_INFORMATION, tlsCipherSuites);
    FIELD(GP211_SCP_INFORMATION, tlsCipherSuitesLength);
    FIELD(GP211_SCP_INFORMATION, maxPskLength);

    printf("GP211_CARD_CAPABILITY_INFORMATION %zu\n", sizeof(GP211_CARD_CAPABILITY_INFORMATION));
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, scpInformation);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, scpInformationLength);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, ssdPrivileges);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, appPrivileges);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, lfdbhAlgorithms);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, lfdbhAlgorithmsLength);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, lfdbencryptionCipherSuites);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, tokenCipherSuites);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, receiptCipherSuites);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, dapCipherSuites);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, keyParameterReferenceList);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, keyParameterReferenceListLength);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, elfUpgrade);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, tokenIdentifierDenyList);
    FIELD(GP211_CARD_CAPABILITY_INFORMATION, securityDomainSelfRemoval);

    return 0;
}
