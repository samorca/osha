from __future__ import annotations

import src.database as database
from src.database.base import Base
from src.database.models import (
    OrganizationMembershipModel,
    OrganizationModel,
    UserEmailModel,
    UserModel,
)


def test_user_account_models_are_registered_and_exported() -> None:
    assert database.UserModel is UserModel
    assert database.UserEmailModel is UserEmailModel
    assert database.OrganizationModel is OrganizationModel
    assert (
        database.OrganizationMembershipModel
        is OrganizationMembershipModel
    )

    assert {
        "users",
        "user_emails",
        "organizations",
        "organization_memberships",
    } <= Base.metadata.tables.keys()


def test_user_account_uniqueness_and_cascade_constraints() -> None:
    user_constraints = {
        constraint.name
        for constraint in UserModel.__table__.constraints
    }
    email_constraints = {
        constraint.name
        for constraint in UserEmailModel.__table__.constraints
    }
    membership_constraints = {
        constraint.name
        for constraint in OrganizationMembershipModel.__table__.constraints
    }

    assert "uq_users_normalized_username" in user_constraints
    assert "uq_user_emails_normalized_email" in email_constraints
    assert "uq_organization_memberships_org_user" in membership_constraints
    assert {
        "fk_user_emails_user_id_users",
    } <= email_constraints
    assert {
        "fk_organization_memberships_user_id_users",
        "fk_organization_memberships_organization_id_organizations",
    } <= membership_constraints

    for constraint in (
        *UserEmailModel.__table__.foreign_key_constraints,
        *OrganizationMembershipModel.__table__.foreign_key_constraints,
    ):
        assert next(iter(constraint.elements)).ondelete == "CASCADE"
