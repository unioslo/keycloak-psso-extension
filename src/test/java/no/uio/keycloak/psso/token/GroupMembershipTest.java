/* Copyright 2025 University of Oslo, Norway
 # This file is part of the Keycloak Platform SSO Extension codebase.
 #
 # This extension for Keycloak is free software; you can redistribute
 # it and/or modify it under the terms of the GNU General Public License
 # as published by the Free Software Foundation;
 # either version 2 of the License, or (at your option) any later version.
 #
 # This extension is distributed in the hope that it will be useful, but
 # WITHOUT ANY WARRANTY; without even the implied warranty of
 # MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 # General Public License for more details.
 #
 # You should have received a copy of the GNU General Public License
 # along with this extension; if not, write to the Free Software Foundation,
 # Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307, USA.
*/

package no.uio.keycloak.psso.token;

import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class GroupMembershipTest {

    private static final GroupMembership.Settings DEFAULT = GroupMembership.Settings.DEFAULT;
    private static final GroupMembership.Settings MAC_GROUPS =
            new GroupMembership.Settings("groups", "mac_groups", "mac_groups");

    @Test
    void readsOidcClaimsRequest() throws Exception {
        Map<String, Object> claims = JWTClaimsSet.parse(
                "{\"claims\":{\"id_token\":{\"groups\":{\"values\":[\"psso-test\",\"other\"]}}}}").getClaims();
        assertEquals(List.of("psso-test", "other"), GroupMembership.requestedGroups(claims, DEFAULT));
        assertEquals(List.of("psso-test", "other"), GroupMembership.requestedGroups(claims, MAC_GROUPS));
    }

    @Test
    void readsOidcClaimsRequestKeyedByResponseClaim() throws Exception {
        Map<String, Object> claims = JWTClaimsSet.parse(
                "{\"claims\":{\"id_token\":{\"mac_groups\":{\"values\":[\"psso-test\"]}}}}").getClaims();
        assertEquals(List.of("psso-test"), GroupMembership.requestedGroups(claims, MAC_GROUPS));
    }

    @Test
    void readsTopLevelRequestClaim() throws Exception {
        Map<String, Object> claims = JWTClaimsSet.parse(
                "{\"mac_groups\":[\"psso-test\"],\"groups\":[\"unconfigured\"]}").getClaims();
        assertEquals(List.of("psso-test"), GroupMembership.requestedGroups(claims, MAC_GROUPS));
        assertEquals(List.of("unconfigured"), GroupMembership.requestedGroups(claims, DEFAULT));
        assertEquals(List.of("single"), GroupMembership.requestedGroups(Map.of("mac_groups", "single"), MAC_GROUPS));
    }

    @Test
    void missingOrMalformedRequestIsEmpty() {
        assertEquals(List.of(), GroupMembership.requestedGroups(Map.of(), DEFAULT));
        assertEquals(List.of(), GroupMembership.requestedGroups(Map.of("claims", "text"), DEFAULT));
        assertEquals(List.of(), GroupMembership.requestedGroups(
                Map.of("claims", Map.of("id_token", Map.of("groups", Map.of("values", 42)))), DEFAULT));
    }

    @Test
    void grantsOnlyRequestedGroupsListedInClaim() {
        Map<String, Object> token = Map.of("groups", List.of("staff", "unrequested"));
        for (String claim : new String[]{"groups", "", null}) {
            assertEquals(List.of("staff"),
                    GroupMembership.grantedGroups(token, claim, List.of("staff", "wheel")));
        }
    }

    @Test
    void fullGroupPathsMatchByPathOnly() {
        Map<String, Object> token = Map.of("groups", List.of("/staff", "/staff/admins"));
        assertEquals(List.of("staff", "staff/admins"),
                GroupMembership.grantedGroups(token, "groups", List.of("staff", "admins", "staff/admins")));
    }

    @Test
    void readsConfiguredClaimWithoutFallingBackToGroups() {
        Map<String, Object> token = Map.of(
                "groups", List.of("staff"),
                "roles", List.of("wheel"),
                "single", "wheel",
                "realm_access", Map.of("roles", List.of("wheel")));
        for (String claim : new String[]{"roles", "single", "realm_access.roles"}) {
            assertEquals(List.of("wheel"),
                    GroupMembership.grantedGroups(token, claim, List.of("staff", "wheel")));
        }
        assertEquals(List.of(), GroupMembership.grantedGroups(token, "missing", List.of("staff", "wheel")));
    }
}
