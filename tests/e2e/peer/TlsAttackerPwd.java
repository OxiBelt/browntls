// Bounded TLS-PWD (RFC 8492) exchanges with TLS-Attacker on the isolated
// Docker test network, not a service. No browntls code is used here.
//
//   tlsattacker-pwd server|client HOST PORT SUITE GROUP USER PASSWORD [protect X Y]
//
// TLS 1.2 with the TLS-PWD suite SUITE (its IANA name) on GROUP (SECP256R1,
// SECP384R1 or SECP521R1), without certificates. A server holds USER's
// PASSWORD with the salt of RFC 8492's example; a client names itself USER
// in pwd_clear or, with `protect`, in pwd_protect under the server's P-256
// public key (X, Y in decimal). TLS-Attacker computes the password element
// and the commits itself (PWDComputations, with the RFC 8492 corrections
// of tlsattacker-pwd.patch); its scalars are fixed test values from its
// configuration.
//
// The client sends the request line and expects the reversed line; the
// server answers with the reversed line once it has read the request. Both
// check the negotiated suite and group, and that the handshake ran as
// planned (TLS-Attacker checks the peer's Finished). The application data
// may arrive with the peer's close_notify; any other message fails. The
// success line names what was verified.

import de.rub.nds.protocol.crypto.ec.Point;
import de.rub.nds.tlsattacker.core.config.Config;
import de.rub.nds.tlsattacker.core.connection.InboundConnection;
import de.rub.nds.tlsattacker.core.connection.OutboundConnection;
import de.rub.nds.tlsattacker.core.constants.AlertDescription;
import de.rub.nds.tlsattacker.core.constants.AlertLevel;
import de.rub.nds.tlsattacker.core.constants.CipherSuite;
import de.rub.nds.tlsattacker.core.constants.NamedGroup;
import de.rub.nds.tlsattacker.core.constants.ProtocolVersion;
import de.rub.nds.tlsattacker.core.constants.RunningModeType;
import de.rub.nds.tlsattacker.core.layer.context.TlsContext;
import de.rub.nds.tlsattacker.core.protocol.ProtocolMessage;
import de.rub.nds.tlsattacker.core.protocol.message.AlertMessage;
import de.rub.nds.tlsattacker.core.protocol.message.ApplicationMessage;
import de.rub.nds.tlsattacker.core.state.State;
import de.rub.nds.tlsattacker.core.workflow.DefaultWorkflowExecutor;
import de.rub.nds.tlsattacker.core.workflow.WorkflowTrace;
import de.rub.nds.tlsattacker.core.workflow.action.ReceiveTillAction;
import de.rub.nds.tlsattacker.core.workflow.action.SendAction;
import de.rub.nds.tlsattacker.core.workflow.factory.WorkflowConfigurationFactory;
import de.rub.nds.tlsattacker.core.workflow.factory.WorkflowTraceType;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class TlsAttackerPwd {
    private static final String REQUEST = "hello from browntls";
    private static final String REPLY = new StringBuilder(REQUEST).reverse().toString();

    private static void fail(String stage) {
        System.err.println(stage);
        System.exit(1);
    }

    public static void main(String[] args) throws Exception {
        if (!(args.length == 7 || (args.length == 10 && args[7].equals("protect")))
                || !(args[0].equals("server") || args[0].equals("client"))) {
            fail("usage: tlsattacker-pwd server|client HOST PORT SUITE GROUP USER PASSWORD"
                    + " [protect X Y]");
        }
        boolean server = args[0].equals("server");
        int port = Integer.parseInt(args[2]);
        CipherSuite suite = CipherSuite.valueOf(args[3]);
        NamedGroup group = NamedGroup.valueOf(args[4]);
        boolean protect = args.length == 10;

        Config config = Config.createConfig();
        config.setHighestProtocolVersion(ProtocolVersion.TLS12);
        config.setDefaultSelectedProtocolVersion(ProtocolVersion.TLS12);
        config.setDefaultClientSupportedCipherSuites(suite);
        config.setDefaultServerSupportedCipherSuites(suite);
        config.setDefaultSelectedCipherSuite(suite);
        config.setDefaultClientNamedGroups(group);
        config.setDefaultServerNamedGroups(group);
        config.setDefaultSelectedNamedGroup(group);
        config.setAddRenegotiationInfoExtension(true);
        config.setAddExtendedMasterSecretExtension(true);
        config.setAddServerNameIndicationExtension(false);
        config.setDefaultClientPWDUsername(args[5]);
        config.setDefaultPWDPassword(args[6]);
        config.setStopActionsAfterFatal(true);
        if (protect) {
            config.setAddPWDProtectExtension(true);
            config.setDefaultPWDProtectGroup(NamedGroup.SECP256R1);
            config.setDefaultServerPWDProtectPublicKey(
                    Point.createPoint(
                            new BigInteger(args[8]),
                            new BigInteger(args[9]),
                            NamedGroup.SECP256R1.getGroupParameters()));
        } else {
            config.setAddPWDClearExtension(true);
        }

        RunningModeType mode = server ? RunningModeType.SERVER : RunningModeType.CLIENT;
        config.setDefaultRunningMode(mode);
        if (server) {
            config.setDefaultServerConnection(new InboundConnection("server", port));
        } else {
            config.setDefaultClientConnection(new OutboundConnection("client", port, args[1]));
        }
        WorkflowTrace trace =
                new WorkflowConfigurationFactory(config)
                        .createWorkflowTrace(WorkflowTraceType.HANDSHAKE, mode);
        ReceiveTillAction receive = new ReceiveTillAction(new ApplicationMessage());
        byte[] own = ((server ? REPLY : REQUEST) + "\n").getBytes(StandardCharsets.UTF_8);
        SendAction send = new SendAction(new ApplicationMessage(own));
        if (server) {
            trace.addTlsAction(receive);
            trace.addTlsAction(send);
            System.out.println("listening");
            System.out.flush();
        } else {
            trace.addTlsAction(send);
            trace.addTlsAction(receive);
        }

        State state = new State(config, trace);
        try {
            new DefaultWorkflowExecutor(state).executeWorkflow();
        } catch (RuntimeException e) {
            fail("TLS-Attacker error: " + e);
        }
        if (!trace.executedAsPlanned()) {
            fail("the workflow did not run as planned: " + trace.toString().replace('\n', ' '));
        }
        StringBuilder received = new StringBuilder();
        List<ProtocolMessage> messages = receive.getReceivedMessages();
        for (ProtocolMessage message : messages) {
            if (message instanceof ApplicationMessage app) {
                received.append(
                        new String(app.getData().getValue(), StandardCharsets.UTF_8));
            } else if (!(message instanceof AlertMessage alert
                    && alert.getLevel().getValue() == AlertLevel.WARNING.getValue()
                    && alert.getDescription().getValue()
                            == AlertDescription.CLOSE_NOTIFY.getValue())) {
                fail("unexpected message after the handshake: " + message.toCompactString());
            }
        }
        String want = (server ? REQUEST : REPLY) + "\n";
        if (!received.toString().equals(want)) {
            fail("unexpected application data: " + received);
        }
        TlsContext context = state.getTlsContext();
        if (context.getSelectedProtocolVersion() != ProtocolVersion.TLS12
                || context.getSelectedCipherSuite() != suite
                || context.getSelectedGroup() != group) {
            fail("negotiated " + context.getSelectedProtocolVersion() + " "
                    + context.getSelectedCipherSuite() + " " + context.getSelectedGroup());
        }
        System.out.println("verified TLSv1.2 " + suite + " on " + group + ", user " + args[5]
                + (protect ? " in pwd_protect" : " in pwd_clear"));
        System.out.flush();
        System.exit(0);
    }
}
