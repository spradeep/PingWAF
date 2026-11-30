//! Make `rewrite_rules.condition_expr` a non-null string.
//!
//! Empty means "every request", and that is how the console renders it — but
//! the column was nullable and the create handler stored `NULL` for an empty
//! condition. The list API then returned `"condition_expr": null`, while the
//! dashboard's type (and its expression parser) expect a string, so opening the
//! editor of a condition-less rule crashed the page with
//! `Cannot read properties of null (reading 'trim')`.
//!
//! The column now carries `''` for "always": the API contract and the database
//! agree, and no future writer can reintroduce the null.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let connection = manager.get_connection();
        connection
            .execute_unprepared(
                "UPDATE rewrite_rules SET condition_expr = '' \
                 WHERE condition_expr IS NULL",
            )
            .await?;
        connection
            .execute_unprepared(
                "ALTER TABLE rewrite_rules \
                 ALTER COLUMN condition_expr SET DEFAULT ''",
            )
            .await?;
        connection
            .execute_unprepared(
                "ALTER TABLE rewrite_rules \
                 ALTER COLUMN condition_expr SET NOT NULL",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let connection = manager.get_connection();
        connection
            .execute_unprepared(
                "ALTER TABLE rewrite_rules \
                 ALTER COLUMN condition_expr DROP NOT NULL",
            )
            .await?;
        connection
            .execute_unprepared(
                "ALTER TABLE rewrite_rules \
                 ALTER COLUMN condition_expr DROP DEFAULT",
            )
            .await?;
        Ok(())
    }
}
