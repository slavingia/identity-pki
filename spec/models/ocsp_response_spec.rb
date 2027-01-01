require 'rails_helper'

RSpec.describe OcspResponse do
  let(:ocsp_response) { described_class.new(service_request, response) }
  let(:certificate) { Certificate.new(x509_cert) }

  let(:certificate_error) do
    TokenService.open(
      certificate.send(:token_for_invalid_certificate, {})
    )['error']
  end

  let(:certificate_store) { CertificateStore.instance }

  let(:cert_collection) do
    create_certificate_set(
      root_count: 2,
      intermediate_count: 2,
      leaf_count: 2
    )
  end

  let(:root_certs) { certificates_in_collection(cert_collection, :type, :root) }
  let(:intermediate_certs) { certificates_in_collection(cert_collection, :type, :intermediate) }
  let(:leaf_certs) { certificates_in_collection(cert_collection, :type, :leaf) }
  let(:cert) { leaf_certs.first }

  let(:root_cert) { root_certs.first.x509_cert }
  let(:intermediate_cert) { intermediate_certs.first.x509_cert }
  let(:leaf_cert) { leaf_certs.first.x509_cert }
  let(:status) { :valid }
  let(:valid_ocsp) { true }

  let(:service_request) do
    service = OcspService.new(certificate)
    service.send(:build_request)
    service
  end

  let(:request_der) { service_request.request.to_der }

  let(:response) do
    OpenSSL::OCSP::Response.new(
      create_ocsp_response(request_der, cert_collection, status, valid_ocsp)
    )
  end

  let(:ca_file_path) { data_file_path('certs.pem') }

  let(:ca_file_content) do
    cert_collection.map { |info| info[:certificate] }.map(&:to_pem).join("\n\n")
  end

  let(:root_cert_key_ids) { root_certs.map(&:key_id) }
  before(:each) do
    allow(IO).to receive(:binread).with(ca_file_path).and_return(ca_file_content)
    allow(IdentityConfig.store).to receive(:trusted_ca_root_identifiers).and_return(
      root_cert_key_ids
    )
    certificate_store.clear_root_identifiers
    certificate_store.add_pem_file(ca_file_path)
  end

  context 'a leaf cert' do
    let(:x509_cert) { leaf_cert }

    describe 'to_pem' do
      let(:pem) { ocsp_response.to_pem.split(/\n/) }

      it 'has a preamble line' do
        expect(pem).to include('----- BEGIN OCSP -----')
      end

      it 'has a postamble line' do
        expect(pem).to include('----- END OCSP -----')
      end
    end

    describe 'to_text' do
      let(:text) { ocsp_response.to_text }

      it 'has the subject certificate serial number' do
        expect(text).to include("Serial: #{certificate.serial}")
      end
    end

    describe '#logging_filename' do
      it 'includes keys and serial number' do
        expect(ocsp_response.logging_filename).to eq 'OCSP:' + [
          certificate.key_id,
          certificate.signing_key_id,
          certificate.serial,
        ].join('::')
      end
    end

    describe '#logging_content' do
      it 'includes the plaintext and the PEM form' do
        expect(ocsp_response.logging_content).to eq [
          certificate.to_pem,
          ocsp_response.to_pem,
          ocsp_response.to_text,
        ].join("\n")
      end
    end

    describe 'a cert that is revoked via ocsp' do
      let(:status) { :revoked }
      let(:ca_file_path) { data_file_path('certs.pem') }

      let(:ca_file_content) do
        cert_collection.map { |info| info[:certificate] }.map(&:to_pem).join("\n\n")
      end

      let(:root_cert_key_ids) { root_certs.map(&:key_id) }
      before(:each) do
        allow(IO).to receive(:binread).with(ca_file_path).and_return(ca_file_content)
        allow(IdentityConfig.store).to receive(:trusted_ca_root_identifiers).and_return(
          root_cert_key_ids
        )
        certificate_store.clear_root_identifiers
        certificate_store.add_pem_file(ca_file_path)
      end

      it { expect(ocsp_response.revoked?).to be_truthy }

      describe 'but with a "malformed" ocsp request' do
        let(:valid_ocsp) { false }

        it { expect(ocsp_response.revoked?).to be_falsey }
      end
    end

    describe 'an answer that the cert is good' do
      let(:answer_options) { {} }
      let(:response) do
        OpenSSL::OCSP::Response.new(
          create_ocsp_response(request_der, cert_collection, status, **answer_options)
        )
      end
      let(:on_saved_list) { true }

      before do
        allow(CertificateAuthority).to receive(:revoked?).and_return(on_saved_list)
      end

      it 'is used when it is current and about this cert' do
        expect(ocsp_response.revoked?).to eq(false)
        expect(CertificateAuthority).not_to have_received(:revoked?)
      end

      context 'with no date for the next update' do
        let(:answer_options) { { next_update: nil } }

        it { expect(ocsp_response.revoked?).to eq(false) }
      end

      shared_examples 'falls back to the saved revocation list' do
        it 'is revoked when the saved list has the cert' do
          expect(ocsp_response.revoked?).to eq(true)
        end

        context 'when the saved list does not have the cert' do
          let(:on_saved_list) { false }

          it 'is not revoked, and the answer is logged' do
            expect(CertificateLoggerService).to receive(:log_ocsp_response).with(ocsp_response)

            expect(ocsp_response.revoked?).to eq(false)
          end
        end
      end

      context 'when the server does not know the cert' do
        let(:status) { :unknown }

        it_behaves_like 'falls back to the saved revocation list'
      end

      context 'when the answer is out of date' do
        let(:answer_options) { { this_update: 3.days.ago, next_update: 2.days.ago } }

        it_behaves_like 'falls back to the saved revocation list'
      end

      context 'when the answer is about a cert with another serial number' do
        let(:answer_options) do
          other = leaf_certs.find { |leaf| leaf.serial != certificate.serial }
          { answer_for: OpenSSL::OCSP::CertificateId.new(
            other.x509_cert, intermediate_cert, OpenSSL::Digest.new('SHA1')
          ) }
        end

        it_behaves_like 'falls back to the saved revocation list'
      end

      context 'when the answer is about a cert from another issuer' do
        let(:answer_options) do
          { answer_for: OpenSSL::OCSP::CertificateId.new(
            leaf_cert, root_cert, OpenSSL::Digest.new('SHA1')
          ) }
        end

        it_behaves_like 'falls back to the saved revocation list'
      end
    end

    describe 'with no server response' do
      let(:response) {}

      describe '#logging_content' do
        it { expect(ocsp_response.logging_content).to eq 'No Response' }
      end

      describe '#to_text' do
        it { expect(ocsp_response.to_text).to match(/Invalid Response/) }
      end
    end
  end
end
