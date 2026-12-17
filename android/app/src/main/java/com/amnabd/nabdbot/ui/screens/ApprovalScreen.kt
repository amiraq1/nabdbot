package com.amnabd.nabdbot.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTextStyles
import com.amnabd.nabdbot.ui.theme.NabdbotTheme

private enum class ApprovalDecision {
    PENDING,
    APPROVED,
    REJECTED
}

@Composable
fun ApprovalScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors
    var decision by remember { mutableStateOf(ApprovalDecision.PENDING) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md),
        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.lg)
    ) {
        Text(
            text = if (isRtl) "بطاقة الموافقة الأمنية" else "Approval Gate",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )

        // High-contrast static approval card (no backdrop blur, no gradients)
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = colorScheme.surfaceContainerLowest,
            border = BorderStroke(1.5.dp, colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(NabdbotSpacing.lg),
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
            ) {
                // Risk & static 300s countdown row
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colorScheme.errorContainer
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Warning,
                                contentDescription = null,
                                tint = colorScheme.onErrorContainer,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (isRtl) "خطورة مرتفعة" else "HIGH RISK",
                                style = MaterialTheme.typography.labelMedium,
                                color = colorScheme.onErrorContainer
                            )
                        }
                    }

                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = extendedColors.warningContainer
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Schedule,
                                contentDescription = null,
                                tint = extendedColors.onWarningContainer,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Text(
                                    text = "300s (05:00)",
                                    style = NabdbotTextStyles.monoSm,
                                    color = extendedColors.onWarningContainer
                                )
                            }
                        }
                    }
                }

                // Action Type
                Column(verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)) {
                    Text(
                        text = if (isRtl) "نوع الإجراء" else "Action Type",
                        style = MaterialTheme.typography.labelMedium,
                        color = colorScheme.onSurfaceVariant
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                        Text(
                            text = if (isRtl) {
                                "إرسال بريد إلكتروني خارجي (send_email)"
                            } else {
                                "External Email Dispatch (send_email)"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            color = colorScheme.onSurface
                        )
                    }
                }

                HorizontalDivider(color = colorScheme.outlineVariant)

                // Destination (isolated LTR technical string)
                Column(verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)) {
                    Text(
                        text = if (isRtl) "الوجهة" else "Destination",
                        style = MaterialTheme.typography.labelMedium,
                        color = colorScheme.onSurfaceVariant
                    )
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = colorScheme.surfaceContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = "https://mail.example.com/api/v1/send -> team-updates@example.com",
                                style = NabdbotTextStyles.monoSm,
                                color = colorScheme.onSurface,
                                modifier = Modifier.padding(NabdbotSpacing.md)
                            )
                        }
                    }
                }

                // action_hash monospace block
                Column(verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)) {
                    Text(
                        text = if (isRtl) "بصمة الإجراء (action_hash)" else "Action Hash (action_hash)",
                        style = MaterialTheme.typography.labelMedium,
                        color = colorScheme.onSurfaceVariant
                    )
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = colorScheme.surfaceContainerHighest,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                                style = NabdbotTextStyles.monoMd,
                                color = colorScheme.onSurface,
                                modifier = Modifier.padding(NabdbotSpacing.md)
                            )
                        }
                    }
                }

                // Decision status banner (demo local state)
                if (decision != ApprovalDecision.PENDING) {
                    val approved = decision == ApprovalDecision.APPROVED
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = if (approved) extendedColors.successContainer else colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = when {
                                approved && isRtl -> "حالة العرض التجريبي: تمت الموافقة على التنفيذ."
                                approved -> "Demo state: Execution approved."
                                isRtl -> "حالة العرض التجريبي: تم رفض الإجراء وإلغاؤه."
                                else -> "Demo state: Action rejected and cancelled."
                            },
                            style = MaterialTheme.typography.labelLarge,
                            color = if (approved) extendedColors.onSuccessContainer else colorScheme.onErrorContainer,
                            modifier = Modifier.padding(NabdbotSpacing.md)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(NabdbotSpacing.xs))

                // Approve & Reject buttons (>= 48.dp touch target)
                Button(
                    onClick = { decision = ApprovalDecision.APPROVED },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = extendedColors.success,
                        contentColor = extendedColors.onSuccess
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.Check, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "الموافقة على التنفيذ" else "Approve Execution",
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                OutlinedButton(
                    onClick = { decision = ApprovalDecision.REJECTED },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.5.dp, colorScheme.error),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = colorScheme.error
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.Close, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "رفض الإجراء" else "Reject Action",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}
