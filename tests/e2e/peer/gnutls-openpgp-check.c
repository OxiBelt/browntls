/* Preflight a generated public OpenPGP fixture with the GnuTLS 3.5 peer.
 * Exit 10 or 11 only for the known Direct Key or User ID self-signature
 * rejections; any other error is hard. The input is a public certificate.
 */
#include <gnutls/gnutls.h>
#include <gnutls/openpgp.h>
#include <stdio.h>
#include <stdlib.h>

static int read_public_certificate(const char *path, gnutls_datum_t *out)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long length = ftell(file);
    if (length <= 0 || length > 16384 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    out->data = malloc((size_t)length);
    if (out->data == NULL || fread(out->data, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        free(out->data);
        return -1;
    }
    fclose(file);
    out->size = (unsigned int)length;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    gnutls_datum_t data = {0};
    if (read_public_certificate(argv[1], &data) != 0) {
        fputs("cannot read public OpenPGP fixture\n", stderr);
        return 1;
    }
    if (gnutls_global_init() < 0) {
        free(data.data);
        return 1;
    }
    gnutls_openpgp_crt_t cert;
    gnutls_openpgp_keyring_t ring;
    int cert_init = gnutls_openpgp_crt_init(&cert);
    int ring_init = gnutls_openpgp_keyring_init(&ring);
    int imported = cert_init < 0 ? cert_init :
        gnutls_openpgp_crt_import(cert, &data, GNUTLS_OPENPGP_FMT_RAW);
    int ring_imported = ring_init < 0 ? ring_init :
        gnutls_openpgp_keyring_import(ring, &data, GNUTLS_OPENPGP_FMT_RAW);
    unsigned int self_status = 0, ring_status = 0;
    int self = imported < 0 ? imported :
        gnutls_openpgp_crt_verify_self(cert, 0, &self_status);
    int trusted = imported < 0 || ring_imported < 0 ? -1 :
        gnutls_openpgp_crt_verify_ring(cert, ring, 0, &ring_status);
    int result = 0;
    if (self < 0 || trusted < 0 || ring_status != 0 || self_status != 0) {
        fprintf(stderr, "OpenPGP fixture self=%d/0x%x ring=%d/0x%x\n",
                self, self_status, trusted, ring_status);
        if (self == 0 && ring_status == 0 &&
            self_status == (GNUTLS_CERT_INVALID | GNUTLS_CERT_SIGNATURE_FAILURE)) {
            if (trusted == 0)
                result = 10;
            else if (trusted == GNUTLS_E_INTERNAL_ERROR)
                result = 11;
            else
                result = 1;
        } else {
            result = 1;
        }
    }
    if (ring_init >= 0)
        gnutls_openpgp_keyring_deinit(ring);
    if (cert_init >= 0)
        gnutls_openpgp_crt_deinit(cert);
    gnutls_global_deinit();
    free(data.data);
    return result;
}
