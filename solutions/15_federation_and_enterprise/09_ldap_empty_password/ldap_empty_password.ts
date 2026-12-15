// An LDAP simple bind with a name and an empty password is an
// unauthenticated bind, and servers answer it with success: the connection
// is anonymous, and the application is told the bind worked. A login form
// that trusts that answer accepts a user name and no password. RFC 4513
// section 6.3.1: clients "should actively detect unauthenticated Bind
// requests (by verifying that the supplied password is not empty)". Section 5.1.2 describes the bind that succeeds anyway:
//
//	directory.bind("uid=alice,ou=people,dc=example,dc=com", "")  // true
//
// TODO:
//  1. Make login refuse an empty password without asking the directory,
//     and keep accepting a bind that succeeds with a password.
export interface Directory {
	/** An LDAP simple Bind: true when the directory answers success. */
	bind(dn: string, password: string): boolean;
}

export function login(directory: Directory, dn: string, password: string): boolean {
	if (password.length === 0) return false;
	return directory.bind(dn, password);
}
