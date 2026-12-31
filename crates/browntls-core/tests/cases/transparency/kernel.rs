// The kernel TLS handover keeps the server's evidence and status. Included
// by `cases/transparency.rs`.

#[test]
fn a_kernel_connection_keeps_the_list_and_status() {
    init_logging();
    let fx = Fixture::new();
    let list = list(&[fx.sct(&fx.log_a)]);
    for v in VERSIONS {
        let mut client = client_with(&fx.pki, Some(fx.requirements(&[&fx.log_a])), v);
        client.enable_secret_extraction = true;
        let server = server(&fx.chain, Some(list.clone()), None, v);
        let (c, _s, cr, sr) = connect(&Arc::new(client), &server);
        cr.unwrap();
        sr.unwrap();
        let (_, kernel) = c.dangerous_into_kernel_connection().unwrap();
        assert_eq!(kernel.peer_transparency_info(), Some(&list[..]));
        assert_eq!(kernel.peer_transparency_status(), Some(status(1, 1, 0)));
    }
}
